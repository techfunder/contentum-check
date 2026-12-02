// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Techfunder World AG
'use strict';
const test = require('node:test'); const assert = require('node:assert');
const http = require('http'), fs = require('fs'), path = require('path');
const { serve, agentCard, isLoopback } = require('../src/a2a');
const { createChecker } = require('../src/agent');
const { validate } = require('./helpers/validate');
const { complete, blocked } = require('./helpers/fixtures');
const schema = require('../schema/result.v1.schema.json');

function req(base, method, p, body, headers) {
  return new Promise((resolve, reject) => {
    const u = new URL(base + p);
    const r = http.request({ host: u.hostname, port: u.port, path: u.pathname + u.search, method, headers: Object.assign(body ? { 'Content-Type': 'application/json' } : {}, headers) }, res => {
      let d = ''; res.on('data', c => d += c); res.on('end', () => { let j = null; try { j = JSON.parse(d); } catch (e) { /* not json */ } resolve({ status: res.statusCode, headers: res.headers, text: d, json: j }); });
    });
    r.on('error', reject); if (body) r.write(typeof body === 'string' ? body : JSON.stringify(body)); r.end();
  });
}
const msg = (parts, extra) => ({ message: Object.assign({ messageId: 'm-1', role: 'ROLE_USER', parts }, extra) });
const rpc = (method, params, id) => ({ jsonrpc: '2.0', id: id === undefined ? 1 : id, method, params });

let s, base;
test.before(async () => {
  s = await serve({ port: 0, checker: createChecker({ run: async d => d.startsWith('refused') ? blocked(d) : complete(d) }) });
  base = s.url;
});
test.after(() => new Promise(r => s.server.close(r)));

test('binds to loopback by default', () => { assert.strictEqual(s.host, '127.0.0.1'); assert.ok(s.loopback); assert.ok(isLoopback('::1')); assert.ok(!isLoopback('0.0.0.0')); });

test('agent card is served, cacheable and matches the committed file', async () => {
  const r = await req(base, 'GET', '/.well-known/agent-card.json');
  assert.strictEqual(r.status, 200);
  assert.ok(/max-age/.test(r.headers['cache-control']));
  const c = r.json;
  for (const k of ['name', 'description', 'supportedInterfaces', 'version', 'capabilities', 'defaultInputModes', 'defaultOutputModes', 'skills']) assert.ok(c[k], k);
  assert.ok(c.supportedInterfaces.every(i => i.url && i.protocolBinding && i.protocolVersion === '1.0'));
  assert.ok(c.supportedInterfaces[0].url.startsWith(base));
  for (const sk of c.skills) for (const k of ['id', 'name', 'description', 'tags']) assert.ok(sk[k], sk.id + k);
  assert.strictEqual(c.version, require('../package.json').version);
  assert.strictEqual((await req(base, 'GET', '/.well-known/agent.json')).status, 200);
  assert.strictEqual((await req(base, 'GET', '/.well-known/agent-card.json', null, { 'If-None-Match': r.headers.etag })).status, 304);
  const file = JSON.parse(fs.readFileSync(path.join(__dirname, '..', '.well-known', 'agent-card.json'), 'utf8'));
  assert.deepStrictEqual(file, agentCard('http://127.0.0.1:8787'), 'run: node -e "..." to regenerate .well-known/agent-card.json (see AGENTS.md)');
});

test('JSON-RPC SendMessage: text part with a domain completes with a schema-valid artifact', async () => {
  const r = await req(base, 'POST', '/a2a', rpc('SendMessage', msg([{ text: 'Please check example.org, thanks.' }])), { 'A2A-Version': '1.0' });
  assert.strictEqual(r.status, 200);
  const t = r.json.result.task;
  assert.strictEqual(t.status.state, 'TASK_STATE_COMPLETED');
  assert.ok(t.id && t.contextId);
  const data = t.artifacts[0].parts.find(p => p.data).data;
  assert.deepStrictEqual(validate(schema, data), []);
  assert.strictEqual(data.domain, 'example.org');
  assert.ok(t.artifacts[0].parts.find(p => p.text).text.includes('grade'));
  const g = await req(base, 'POST', '/a2a', rpc('GetTask', { id: t.id }, 2));
  assert.strictEqual(g.json.result.id, t.id);
  const l = await req(base, 'POST', '/a2a', rpc('ListTasks', { contextId: t.contextId }, 3));
  assert.strictEqual(l.json.result.tasks.length, 1);
});

test('data part with domain; refused target gives REJECTED', async () => {
  const a = await req(base, 'POST', '/a2a', rpc('SendMessage', msg([{ data: { domain: 'example.net' }, mediaType: 'application/json' }])));
  assert.strictEqual(a.json.result.task.status.state, 'TASK_STATE_COMPLETED');
  const b = await req(base, 'POST', '/a2a', rpc('SendMessage', msg([{ text: 'check refused.org' }])));
  assert.strictEqual(b.json.result.task.status.state, 'TASK_STATE_REJECTED');
  assert.strictEqual(b.json.result.task.artifacts[0].parts.find(p => p.data).data.status, 'blocked');
});

test('missing or non-public domain asks for input; a follow-up message continues the same task', async () => {
  for (const text of ['hello there', 'check 127.0.0.1', 'check localhost']) {
    const r = await req(base, 'POST', '/a2a', rpc('SendMessage', msg([{ text }])));
    assert.strictEqual(r.json.result.task.status.state, 'TASK_STATE_INPUT_REQUIRED', text);
    assert.strictEqual(r.json.result.task.artifacts.length, 0);
  }
  const first = (await req(base, 'POST', '/a2a', rpc('SendMessage', msg([{ text: 'hi' }])))).json.result.task;
  const second = await req(base, 'POST', '/a2a', rpc('SendMessage', msg([{ text: 'example.org' }], { messageId: 'm-2', taskId: first.id, contextId: first.contextId })));
  assert.strictEqual(second.json.result.task.id, first.id);
  assert.strictEqual(second.json.result.task.status.state, 'TASK_STATE_COMPLETED');
  const third = await req(base, 'POST', '/a2a', rpc('SendMessage', msg([{ text: 'again.org' }], { messageId: 'm-3', taskId: first.id })));
  assert.strictEqual(third.json.error.code, -32004);   // terminal task takes no more messages
});

test('explain-finding skill, text and data', async () => {
  const a = await req(base, 'POST', '/a2a', rpc('SendMessage', msg([{ text: 'explain dmarc' }])));
  const f = a.json.result.task.artifacts[0].parts.find(p => p.data).data;
  assert.strictEqual(f.id, 'dmarc'); assert.strictEqual(f.status, 'fail');
  const b = await req(base, 'POST', '/a2a', rpc('SendMessage', msg([{ data: { skill: 'explain-finding', id: 'hsts', status: 'warn' } }])));
  assert.strictEqual(b.json.result.task.artifacts[0].parts.find(p => p.data).data.status, 'warn');
});

test('JSON-RPC errors use A2A codes', async () => {
  const code = async (body, headers) => (await req(base, 'POST', '/a2a', body, headers)).json.error.code;
  assert.strictEqual(await code('{bad'), -32700);
  assert.strictEqual(await code({ jsonrpc: '2.0', id: 1 }), -32600);
  assert.strictEqual(await code(rpc('Nope', {})), -32601);
  assert.strictEqual(await code(rpc('SendMessage', { message: { parts: [] } })), -32602);
  assert.strictEqual(await code(rpc('SendMessage', msg([{ url: 'http://x/y' }]))), -32005);
  assert.strictEqual(await code(rpc('GetTask', { id: 'missing' })), -32001);
  assert.strictEqual(await code(rpc('SendMessage', msg([{ text: 'a.org' }], { taskId: 'missing' }))), -32001);
  assert.strictEqual(await code(rpc('SendStreamingMessage', msg([{ text: 'a.org' }]))), -32004);
  assert.strictEqual(await code(rpc('CreateTaskPushNotificationConfig', {})), -32003);
  assert.strictEqual(await code(rpc('GetExtendedAgentCard')), -32007);
  assert.strictEqual(await code(rpc('GetTask', { id: 'x' }), { 'A2A-Version': '0.5' }), -32009);
  const done = (await req(base, 'POST', '/a2a', rpc('SendMessage', msg([{ text: 'x.org' }])))).json.result.task;
  assert.strictEqual(await code(rpc('CancelTask', { id: done.id })), -32002);
});

test('HTTP+JSON binding', async () => {
  const a = await req(base, 'POST', '/a2a/v1/message:send', msg([{ text: 'check example.org' }]), { 'Content-Type': 'application/a2a+json', 'A2A-Version': '1.0' });
  assert.strictEqual(a.status, 200); assert.ok(a.headers['content-type'].startsWith('application/a2a+json'));
  const t = a.json.task; assert.strictEqual(t.status.state, 'TASK_STATE_COMPLETED');
  assert.strictEqual((await req(base, 'GET', '/a2a/v1/tasks/' + t.id)).json.id, t.id);
  assert.ok((await req(base, 'GET', '/a2a/v1/tasks')).json.tasks.length >= 1);
  const nf = await req(base, 'GET', '/a2a/v1/tasks/nope');
  assert.strictEqual(nf.status, 404); assert.ok(nf.headers['content-type'].startsWith('application/problem+json'));
  assert.strictEqual((await req(base, 'POST', '/a2a/v1/tasks/' + t.id + ':cancel', '{}')).status, 400);
  assert.strictEqual((await req(base, 'POST', '/a2a/v1/message:stream', msg([{ text: 'a.org' }]))).status, 400);
  const v = await req(base, 'POST', '/a2a/v1/message:send', msg([{ text: 'a.org' }]), { 'A2A-Version': '0.5' });
  assert.strictEqual(v.status, 400); assert.ok(/version-not-supported/.test(v.json.type));
  assert.strictEqual((await req(base, 'POST', '/a2a/v1/message:send', '{bad')).status, 400);
});

test('transport hardening: content type, size, unknown paths, methods', async () => {
  assert.strictEqual((await req(base, 'POST', '/a2a', 'x', { 'Content-Type': 'text/plain' })).status, 415);
  assert.strictEqual((await req(base, 'GET', '/a2a')).status, 405);
  assert.strictEqual((await req(base, 'GET', '/nope')).status, 404);
  const big = await req(base, 'POST', '/a2a', 'x'.repeat(70000)).catch(e => ({ status: 'closed', e }));
  assert.ok(big.status === 413 || big.status === 'closed');
});

test('shipped bin: --serve prints the card URL and serves it on loopback', async () => {
  const { spawn } = require('child_process');
  const p = spawn(process.execPath, [path.join(__dirname, '..', 'bin', 'contentum-check.js'), '--serve', '--port', '0', '--public-url', 'https://agents.example.org'], { stdio: ['ignore', 'pipe', 'pipe'] });
  let err = ''; p.stderr.on('data', c => err += c);
  try {
    const url = await new Promise((resolve, reject) => {
      const t = setTimeout(() => reject(new Error('no start: ' + err)), 5000);
      p.stderr.on('data', () => { const m = err.match(/listening on (http:\/\/127\.0\.0\.1:\d+)/); if (m) { clearTimeout(t); resolve(m[1]); } });
    });
    const r = await req(url, 'GET', '/.well-known/agent-card.json');
    assert.strictEqual(r.status, 200);
    assert.ok(r.json.supportedInterfaces[0].url.startsWith('https://agents.example.org/'));   // --public-url is what the card advertises
  } finally { p.kill(); }
});
