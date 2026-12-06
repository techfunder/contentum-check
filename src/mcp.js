// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Techfunder World AG
'use strict';
// Minimal MCP server over stdio (newline-delimited JSON-RPC 2.0), no SDK. Dual era:
//  - modern (2026-07-28): stateless, every request carries _meta["io.modelcontextprotocol/protocolVersion"]; server/discover.
//  - legacy (2024-11-05 .. 2025-11-25): initialize / notifications/initialized handshake.
// Tools: check_domain, explain_finding, list_checks. Resource: the result JSON Schema.
// stdout carries protocol messages only; diagnostics go to stderr.

const fs = require('fs'), path = require('path');
const pkg = require('../package.json');
const findings = require('./findings');
const { createChecker, INVALID_DOMAIN, summaryText } = require('./agent');

const MODERN = ['2026-07-28'];
const LEGACY = ['2025-11-25', '2025-06-18', '2025-03-26', '2024-11-05'];
const ALL = MODERN.concat(LEGACY);
const PV = 'io.modelcontextprotocol/protocolVersion';
const SI = 'io.modelcontextprotocol/serverInfo';
const SCHEMA_URI = 'contentum-check://schema/result.v1';
const SCHEMA = JSON.parse(fs.readFileSync(path.join(__dirname, '..', 'schema', 'result.v1.schema.json'), 'utf8'));
const SERVER_INFO = { name: 'contentum-check', title: 'CONTENTUM Check', version: pkg.version };
const INSTRUCTIONS = 'Passive external security check of one public domain you own or may check (DNS, one TLS handshake, start-page headers, security.txt). ' +
  'Call check_domain with a domain; the result follows a stable JSON schema (read resource ' + SCHEMA_URI + '). Each finding has status, severity, explanation and a fix hint. ' +
  'Use explain_finding for the meaning of one check id. It never scans ports, logs in or sends payloads, and refuses private or internal targets.';

const ids = findings.catalog().map(c => c.id);
const TOOLS = [
  {
    name: 'check_domain',
    title: 'Check a domain',
    description: 'Run the passive PQC Security Check against one public domain: post-quantum readiness (ML-KEM key exchange, certificate algorithms) plus all security checks (TLS certificate and protocol, security headers, SPF, DMARC, MTA-STS, TLS-RPT, CAA, security.txt). Returns score, grade and findings with severity, plain-English explanation and fix hint. Passive only; refuses IP addresses, localhost and internal names. Takes up to about 30 seconds.',
    inputSchema: {
      type: 'object',
      properties: { domain: { type: 'string', description: 'Public domain name, for example "example.com". A URL is accepted and reduced to its host.', maxLength: 300 } },
      required: ['domain'], additionalProperties: false
    },
    outputSchema: SCHEMA,
    annotations: { title: 'Check a domain', readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true }
  },
  {
    name: 'explain_finding',
    title: 'Explain a check',
    description: 'Explain one check id (what it means, severity, how to fix it, references) without running a scan. Optional status chooses which outcome to explain.',
    inputSchema: {
      type: 'object',
      properties: {
        id: { type: 'string', enum: ids, description: 'Check id as found in a result, for example "dmarc".' },
        status: { type: 'string', enum: ['pass', 'warn', 'fail'], description: 'Outcome to explain. Default fail.' }
      },
      required: ['id'], additionalProperties: false
    },
    annotations: { title: 'Explain a check', readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false }
  },
  {
    name: 'list_checks',
    title: 'List checks',
    description: 'List all check ids with group, title and the severity they carry when they warn or fail.',
    inputSchema: { type: 'object', properties: {}, additionalProperties: false },
    annotations: { title: 'List checks', readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false }
  }
];
const RESOURCES = [{ uri: SCHEMA_URI, name: 'result.v1.schema.json', title: 'CONTENTUM Check result schema', description: 'JSON Schema of the check_domain result (schemaVersion 1.x).', mimeType: 'application/schema+json' }];

const rpcError = (id, code, message, data) => ({ jsonrpc: '2.0', id: id === undefined ? null : id, error: data === undefined ? { code, message } : { code, message, data } });
const rpcResult = (id, result) => ({ jsonrpc: '2.0', id, result });
const text = (t, extra) => Object.assign({ content: [{ type: 'text', text: t }] }, extra);

function createServer(opts) {
  const checker = (opts && opts.checker) || createChecker(opts);

  async function callTool(params) {
    const name = params && params.name, args = (params && params.arguments) || {};
    if (name === 'check_domain') {
      if (typeof args.domain !== 'string') return text('Missing required argument "domain" (string).', { isError: true });
      let r;
      try { r = await checker.check(args.domain); } catch (e) { return text('The check could not be completed: ' + (e && e.message || 'error') + '.', { isError: true }); }
      if (r.invalid) return text(INVALID_DOMAIN, { isError: true });
      return text(JSON.stringify(r.report), { structuredContent: r.report, isError: false });
    }
    if (name === 'explain_finding') {
      const f = findings.explain(String(args.id), args.status);
      if (!f) return text('Unknown check id. Known ids: ' + ids.join(', ') + '.', { isError: true });
      return text(JSON.stringify(f), { structuredContent: f, isError: false });
    }
    if (name === 'list_checks') {
      const l = { checks: findings.catalog() };
      return text(JSON.stringify(l), { structuredContent: l, isError: false });
    }
    return null;
  }

  // returns a response object, or null for notifications
  async function handle(msg) {
    if (!msg || typeof msg !== 'object' || Array.isArray(msg) || msg.jsonrpc !== '2.0' || typeof msg.method !== 'string') return rpcError(msg && msg.id, -32600, 'Invalid Request');
    if (msg.id === undefined) return null;   // notifications (initialized, cancelled, ...) need no reply
    const id = msg.id, p = msg.params && typeof msg.params === 'object' ? msg.params : {};
    const meta = p._meta && typeof p._meta === 'object' ? p._meta : {};
    const reqVer = meta[PV];
    let modern = false;
    if (reqVer !== undefined) {
      if (!ALL.includes(reqVer)) return rpcError(id, -32022, 'Unsupported protocol version', { supported: ALL, requested: reqVer });
      modern = MODERN.includes(reqVer);
    }
    const done = (res, cache) => {
      if (!modern) return rpcResult(id, res);
      const out = Object.assign({ resultType: 'complete' }, res);
      out._meta = Object.assign({}, res._meta, { [SI]: SERVER_INFO });
      if (cache) Object.assign(out, { ttlMs: 3600000, cacheScope: 'public' });
      return rpcResult(id, out);
    };
    switch (msg.method) {
      case 'server/discover':
        return rpcResult(id, { resultType: 'complete', supportedVersions: ALL, capabilities: { tools: {}, resources: {} }, _meta: { [SI]: SERVER_INFO }, instructions: INSTRUCTIONS, ttlMs: 3600000, cacheScope: 'public' });
      case 'initialize': {
        const want = p.protocolVersion;
        const ver = LEGACY.includes(want) ? want : LEGACY[0];
        return rpcResult(id, { protocolVersion: ver, capabilities: { tools: { listChanged: false }, resources: { listChanged: false, subscribe: false } }, serverInfo: SERVER_INFO, instructions: INSTRUCTIONS });
      }
      case 'ping': return done({});
      case 'tools/list': return done({ tools: TOOLS }, true);
      case 'tools/call': {
        if (typeof p.name !== 'string') return rpcError(id, -32602, 'Invalid params: name is required');
        const res = await callTool(p);
        if (!res) return rpcError(id, -32602, 'Unknown tool: ' + p.name);
        return done(res);
      }
      case 'resources/list': return done({ resources: RESOURCES }, true);
      case 'resources/templates/list': return done({ resourceTemplates: [] }, true);
      case 'resources/read':
        if (p.uri !== SCHEMA_URI) return rpcError(id, -32002, 'Resource not found', { uri: p.uri });
        return done({ contents: [{ uri: SCHEMA_URI, mimeType: 'application/schema+json', text: JSON.stringify(SCHEMA) }] });
      default: return rpcError(id, -32601, 'Method not found: ' + msg.method);
    }
  }

  async function handleLine(line) {
    let msg;
    try { msg = JSON.parse(line); } catch (e) { return rpcError(null, -32700, 'Parse error'); }
    if (Array.isArray(msg)) {   // batches exist in 2025-03-26 only; answered for compatibility
      if (!msg.length) return rpcError(null, -32600, 'Invalid Request');
      const out = (await Promise.all(msg.map(handle))).filter(Boolean);
      return out.length ? out : null;
    }
    return handle(msg);
  }
  return { handle, handleLine, tools: TOOLS };
}

// read newline-delimited JSON-RPC from input, write responses to output; resolves when input ends and all replies are written
function serveStdio(input, output, opts) {
  const server = createServer(opts);
  const readline = require('readline');
  const rl = readline.createInterface({ input, crlfDelay: Infinity });
  const pending = new Set();
  rl.on('line', line => {
    if (!line.trim()) return;
    const p = server.handleLine(line).then(res => { if (res) output.write(JSON.stringify(res) + '\n'); })
      .catch(e => { process.stderr.write('contentum-check mcp: ' + (e && e.message) + '\n'); })
      .finally(() => pending.delete(p));
    pending.add(p);
  });
  return new Promise(resolve => rl.on('close', () => Promise.all(pending).then(resolve)));
}

module.exports = { createServer, serveStdio, TOOLS, SCHEMA, SCHEMA_URI, SERVER_INFO, MODERN, LEGACY };
