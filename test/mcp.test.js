// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Techfunder World AG
'use strict';
const test = require('node:test'); const assert = require('node:assert');
const { spawn } = require('child_process'); const path = require('path');
const { createServer, SCHEMA_URI } = require('../src/mcp');
const { createChecker } = require('../src/agent');
const { validate } = require('./helpers/validate');
const { complete, blocked } = require('./helpers/fixtures');
const schema = require('../schema/result.v1.schema.json');

const fake = createServer({ checker: createChecker({ run: async d => d.startsWith('refused') ? blocked(d) : complete(d) }) });
const call = (method, params, id) => fake.handle({ jsonrpc: '2.0', id: id === undefined ? 1 : id, method, params });
const MODERN = { _meta: { 'io.modelcontextprotocol/protocolVersion': '2026-07-28', 'io.modelcontextprotocol/clientCapabilities': {} } };

test('legacy handshake: initialize echoes a supported version, notifications get no reply', async () => {
  const r = await call('initialize', { protocolVersion: '2025-03-26', capabilities: {}, clientInfo: { name: 't', version: '0' } });
  assert.strictEqual(r.result.protocolVersion, '2025-03-26');
  assert.strictEqual(r.result.serverInfo.name, 'contentum-check');
  assert.ok(r.result.capabilities.tools);
  assert.strictEqual(await fake.handle({ jsonrpc: '2.0', method: 'notifications/initialized' }), null);
  const r2 = await call('initialize', { protocolVersion: '1999-01-01' });
  assert.strictEqual(r2.result.protocolVersion, '2025-11-25');
});
test('modern era: server/discover and per-request version', async () => {
  const d = await call('server/discover', MODERN);
  assert.ok(d.result.supportedVersions.includes('2026-07-28'));
  assert.strictEqual(d.result.resultType, 'complete');
  assert.ok(d.result.capabilities.tools && d.result.instructions);
  const l = await call('tools/list', MODERN);
  assert.strictEqual(l.result.resultType, 'complete');
  assert.deepStrictEqual(l.result.tools.map(t => t.name), ['check_domain', 'explain_finding', 'list_checks']);
  const bad = await call('tools/list', { _meta: { 'io.modelcontextprotocol/protocolVersion': '1900-01-01' } });
  assert.strictEqual(bad.error.code, -32022);
  assert.ok(bad.error.data.supported.includes('2026-07-28'));
});
test('tools have schemas and read-only annotations', async () => {
  const l = await call('tools/list');
  for (const t of l.result.tools) { assert.strictEqual(t.inputSchema.type, 'object'); assert.strictEqual(t.annotations.readOnlyHint, true); assert.ok(t.description.length > 30); }
  assert.deepStrictEqual(l.result.tools[0].inputSchema.required, ['domain']);
  assert.deepStrictEqual(l.result.tools[0].outputSchema, schema);
});
test('check_domain returns structured content that validates against the schema', async () => {
  const r = await call('tools/call', { name: 'check_domain', arguments: { domain: 'https://www.Example.org/path' } });
  assert.strictEqual(r.result.isError, false);
  assert.deepStrictEqual(validate(schema, r.result.structuredContent), []);
  assert.strictEqual(r.result.structuredContent.domain, 'example.org');
  assert.deepStrictEqual(JSON.parse(r.result.content[0].text), r.result.structuredContent);
  const m = await call('tools/call', Object.assign({ name: 'check_domain', arguments: { domain: 'example.org' } }, MODERN));
  assert.strictEqual(m.result.resultType, 'complete'); assert.strictEqual(m.result.structuredContent.status, 'complete');
});
test('check_domain refuses non-public input and reports refused targets', async () => {
  for (const d of ['127.0.0.1', 'localhost', '10.0.0.1', 'intranet.corp', '']) {
    const r = await call('tools/call', { name: 'check_domain', arguments: { domain: d } });
    assert.strictEqual(r.result.isError, true, d);
  }
  assert.strictEqual((await call('tools/call', { name: 'check_domain', arguments: {} })).result.isError, true);
  const b = await call('tools/call', { name: 'check_domain', arguments: { domain: 'refused.org' } });
  assert.strictEqual(b.result.structuredContent.status, 'blocked');
});
test('explain_finding and list_checks need no scan', async () => {
  const e = await call('tools/call', { name: 'explain_finding', arguments: { id: 'dmarc', status: 'warn' } });
  assert.strictEqual(e.result.structuredContent.id, 'dmarc'); assert.ok(e.result.structuredContent.fix);
  assert.strictEqual((await call('tools/call', { name: 'explain_finding', arguments: { id: 'nope' } })).result.isError, true);
  const l = await call('tools/call', { name: 'list_checks', arguments: {} });
  assert.ok(l.result.structuredContent.checks.length >= 17);
});
test('resources: the schema is readable', async () => {
  assert.strictEqual((await call('resources/list')).result.resources[0].uri, SCHEMA_URI);
  const r = await call('resources/read', { uri: SCHEMA_URI });
  assert.deepStrictEqual(JSON.parse(r.result.contents[0].text), schema);
  assert.strictEqual((await call('resources/read', { uri: 'x://y' })).error.code, -32002);
});
test('protocol errors', async () => {
  assert.strictEqual((await call('nope')).error.code, -32601);
  assert.strictEqual((await call('tools/call', { name: 'nope' })).error.code, -32602);
  assert.strictEqual((await fake.handleLine('{not json')).error.code, -32700);
  assert.strictEqual((await fake.handleLine('{"id":1,"method":"ping"}')).error.code, -32600);
  assert.deepStrictEqual((await call('ping')).result, {});
});

// end to end over real stdio with the shipped bin; only requests that need no network
function stdio(bin, args, lines) {
  return new Promise((resolve, reject) => {
    const p = spawn(process.execPath, [path.join(__dirname, '..', 'bin', bin)].concat(args), { stdio: ['pipe', 'pipe', 'pipe'] });
    let out = '', err = ''; p.stdout.on('data', c => out += c); p.stderr.on('data', c => err += c);
    p.on('close', code => resolve({ code, out: out.split('\n').filter(Boolean), err }));
    p.on('error', reject);
    p.stdin.end(lines.map(l => JSON.stringify(l)).join('\n') + '\n');
  });
}
const SESSION = [
  { jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'test', version: '0' } } },
  { jsonrpc: '2.0', method: 'notifications/initialized' },
  { jsonrpc: '2.0', id: 2, method: 'tools/list' },
  { jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: 'check_domain', arguments: { domain: '192.168.0.1' } } },
  { jsonrpc: '2.0', id: 4, method: 'tools/call', params: { name: 'explain_finding', arguments: { id: 'hsts' } } }
];
for (const [bin, args] of [['contentum-check.js', ['--mcp']], ['contentum-check-mcp.js', []]]) {
  test(`stdio end to end via ${bin} ${args.join(' ')}`, async () => {
    const r = await stdio(bin, args, SESSION);
    assert.strictEqual(r.code, 0);
    const msgs = r.out.map(l => JSON.parse(l));   // every stdout line must be a JSON-RPC message
    assert.strictEqual(msgs.length, 4);
    const by = id => msgs.find(m => m.id === id);
    assert.strictEqual(by(1).result.serverInfo.name, 'contentum-check');
    assert.strictEqual(by(2).result.tools.length, 3);
    assert.strictEqual(by(3).result.isError, true);
    assert.strictEqual(by(4).result.structuredContent.id, 'hsts');
  });
}
test('stdio: modern server/discover over the shipped bin', async () => {
  const r = await stdio('contentum-check.js', ['--mcp'], [{ jsonrpc: '2.0', id: 'd', method: 'server/discover', params: MODERN }]);
  const m = JSON.parse(r.out[0]);
  assert.strictEqual(m.id, 'd'); assert.ok(m.result.supportedVersions.includes('2026-07-28'));
});
