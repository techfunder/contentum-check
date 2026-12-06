// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Techfunder World AG
'use strict';
// A2A (Agent2Agent protocol 1.0) agent card and a minimal server, Node core only, no SDK.
//   Agent card:   GET /.well-known/agent-card.json  (also /.well-known/agent.json)
//   JSON-RPC:     POST /a2a                         SendMessage, GetTask, ListTasks, CancelTask
//   HTTP+JSON:    POST /a2a/v1/message:send, GET /a2a/v1/tasks/{id}, GET /a2a/v1/tasks, POST /a2a/v1/tasks/{id}:cancel
// Skills: check-domain and explain-finding. Tasks complete synchronously; streaming and push notifications are not offered.
// Binds to 127.0.0.1 unless told otherwise. The card is generated, never hand-edited: see test/a2a.test.js.

const http = require('http'), crypto = require('crypto');
const pkg = require('../package.json');
const check = require('./check');
const findings = require('./findings');
const { createChecker, INVALID_DOMAIN, summaryText } = require('./agent');

const A2A_VERSION = '1.0';
const MEDIA = 'application/a2a+json';
const MAX_BODY = 65536, MAX_TASKS = 200;
const DOCS = 'https://github.com/techfunder/contentum-check/blob/main/docs/agents.md';
const TERMINAL = ['TASK_STATE_COMPLETED', 'TASK_STATE_FAILED', 'TASK_STATE_CANCELED', 'TASK_STATE_REJECTED'];

// A2A errors: [JSON-RPC code, HTTP status, type slug]
const ERR = {
  TaskNotFound: [-32001, 404, 'task-not-found'], TaskNotCancelable: [-32002, 400, 'task-not-cancelable'],
  PushNotificationNotSupported: [-32003, 400, 'push-notification-not-supported'], UnsupportedOperation: [-32004, 400, 'unsupported-operation'],
  ContentTypeNotSupported: [-32005, 400, 'content-type-not-supported'], ExtendedAgentCardNotConfigured: [-32007, 400, 'extended-agent-card-not-configured'],
  VersionNotSupported: [-32009, 400, 'version-not-supported'],
  ParseError: [-32700, 400, 'invalid-json'], InvalidRequest: [-32600, 400, 'invalid-request'], MethodNotFound: [-32601, 404, 'method-not-found'],
  InvalidParams: [-32602, 400, 'invalid-params'], Internal: [-32603, 500, 'internal-error']
};
class A2AError extends Error { constructor(name, detail) { super(detail || name); this.a2a = name; this.detail = detail || name; } }

function agentCard(base, apiPrefix) {
  const root = String(base || 'http://127.0.0.1:8787').replace(/\/+$/, '');
  return {
    name: 'CONTENTUM Check',
    description: 'Passive, outside-in PQC Security Check of one public domain: post-quantum readiness (ML-KEM key exchange, certificate algorithms) with its own score, plus TLS certificate and protocol, security headers, SPF, DMARC, MTA-STS, TLS-RPT, CAA and security.txt. ' +
      'Returns a score, a grade and findings with severity, plain-English explanation and fix hint in a stable JSON schema. No port scan, no login attempts, no payloads; private and internal targets are refused.',
    supportedInterfaces: [
      { url: root + (apiPrefix || '/a2a'), protocolBinding: 'JSONRPC', protocolVersion: A2A_VERSION },
      { url: root + (apiPrefix || '/a2a') + '/v1', protocolBinding: 'HTTP+JSON', protocolVersion: A2A_VERSION }
    ],
    provider: { organization: 'Techfunder World AG', url: 'https://contentum.com' },
    version: pkg.version,
    documentationUrl: DOCS,
    capabilities: { streaming: false, pushNotifications: false, extendedAgentCard: false },
    defaultInputModes: ['text/plain', 'application/json'],
    defaultOutputModes: ['application/json', 'text/plain'],
    skills: [
      {
        id: 'check-domain', name: 'Check a domain',
        description: 'Runs the passive security check against one public domain you own or may check and returns the result in the stable schema (schemaVersion 1.x). Input: a domain in a text part ("check example.com") or a data part {"domain": "example.com"}.',
        tags: ['security', 'domain', 'tls', 'dns', 'email-security', 'dmarc', 'spf', 'headers', 'passive', 'audit'],
        examples: ['check example.com', '{"domain": "example.com"}'],
        inputModes: ['text/plain', 'application/json'], outputModes: ['application/json', 'text/plain']
      },
      {
        id: 'explain-finding', name: 'Explain a check',
        description: 'Explains one check id (meaning, severity, fix, references) without scanning. Input: text "explain dmarc" or a data part {"skill": "explain-finding", "id": "dmarc", "status": "fail"}.',
        tags: ['security', 'remediation', 'explanation'],
        examples: ['explain dmarc', '{"skill": "explain-finding", "id": "hsts", "status": "fail"}'],
        inputModes: ['text/plain', 'application/json'], outputModes: ['application/json', 'text/plain']
      }
    ]
  };
}

const uuid = () => crypto.randomUUID();
const now = () => new Date().toISOString();
const agentMsg = (contextId, taskId, t) => ({ messageId: uuid(), contextId, taskId, role: 'ROLE_AGENT', parts: [{ text: t }] });

// what does the client ask for?
function parseRequest(message) {
  let domainText = '';
  for (const part of message.parts) {
    if (part && part.data && typeof part.data === 'object' && !Array.isArray(part.data)) {
      const d = part.data;
      if (d.skill === 'explain-finding' || (d.id && !d.domain)) return { skill: 'explain-finding', id: String(d.id || ''), status: d.status };
      if (typeof d.domain === 'string') return { skill: 'check-domain', input: d.domain };
    }
    if (part && typeof part.text === 'string') domainText += ' ' + part.text;
  }
  const words = domainText.trim().split(/\s+/).map(w => w.replace(/^[("'<]+|[)"'>.,;:!?]+$/g, '')).filter(Boolean);
  const ex = domainText.match(/\bexplain\s+([a-z_]+)(?:\s+(pass|warn|fail))?/i);
  if (ex && findings.explain(ex[1].toLowerCase(), ex[2])) return { skill: 'explain-finding', id: ex[1].toLowerCase(), status: ex[2] && ex[2].toLowerCase() };
  for (const w of words) if (check.normalize(w)) return { skill: 'check-domain', input: w };
  return { skill: 'check-domain', input: '' };
}

function createA2A(opts) {
  const o = Object.assign({ publicUrl: null }, opts);
  const checker = o.checker || createChecker(o);
  const tasks = new Map();
  const remember = t => { tasks.set(t.id, t); if (tasks.size > MAX_TASKS) tasks.delete(tasks.keys().next().value); };
  let bound = null;
  const baseUrl = () => o.publicUrl || bound || 'http://127.0.0.1:8787';

  function validateMessage(m) {
    if (!m || typeof m !== 'object') throw new A2AError('InvalidParams', 'message is required');
    if (typeof m.messageId !== 'string' || !m.messageId) throw new A2AError('InvalidParams', 'message.messageId is required');
    if (m.role !== 'ROLE_USER') throw new A2AError('InvalidParams', 'message.role must be ROLE_USER');
    if (!Array.isArray(m.parts) || !m.parts.length) throw new A2AError('InvalidParams', 'message.parts needs at least one part');
    for (const p of m.parts) if (!p || typeof p !== 'object' || !('text' in p || 'data' in p)) throw new A2AError('ContentTypeNotSupported', 'only text and data parts are supported');
  }

  async function sendMessage(params) {
    const message = params && params.message;
    validateMessage(message);
    let task = message.taskId ? tasks.get(message.taskId) : null;
    if (message.taskId && !task) throw new A2AError('TaskNotFound', 'Task not found: ' + message.taskId);
    if (task && TERMINAL.includes(task.status.state)) throw new A2AError('UnsupportedOperation', 'Task is in a terminal state: ' + task.status.state);
    if (!task) {
      task = { id: uuid(), contextId: message.contextId || uuid(), status: { state: 'TASK_STATE_SUBMITTED', timestamp: now() }, artifacts: [] };
      remember(task);
    }
    const setState = (state, text) => { task.status = { state, timestamp: now() }; if (text) task.status.message = agentMsg(task.contextId, task.id, text); };
    const art = (name, description, t, data) => task.artifacts.push({ artifactId: uuid(), name, description,
      parts: [{ text: t, mediaType: 'text/plain' }, { data, mediaType: 'application/json' }] });
    const req = parseRequest(message);
    try {
      if (req.skill === 'explain-finding') {
        const f = findings.explain(req.id, req.status);
        if (!f) { setState('TASK_STATE_INPUT_REQUIRED', 'Unknown check id. Known ids: ' + findings.catalog().map(c => c.id).join(', ') + '.'); return task; }
        art('Check explanation', 'Meaning, severity and fix for one check', f.explanation + (f.fix ? ' Fix: ' + f.fix : ''), f);
        setState('TASK_STATE_COMPLETED');
        return task;
      }
      if (!check.normalize(req.input)) {
        setState('TASK_STATE_INPUT_REQUIRED', req.input ? INVALID_DOMAIN : 'Which public domain should I check? Send it as text ("check example.com") or as data {"domain": "example.com"}.');
        return task;
      }
      setState('TASK_STATE_WORKING');
      const r = await checker.check(req.input);
      if (r.invalid) { setState('TASK_STATE_INPUT_REQUIRED', INVALID_DOMAIN); return task; }
      art('CONTENTUM Check result', 'Result in schemaVersion ' + r.report.schemaVersion, summaryText(r.report), r.report);
      if (r.report.status === 'blocked') setState('TASK_STATE_REJECTED', r.report.error.message);
      else if (r.report.status === 'error') setState('TASK_STATE_FAILED', r.report.error.message);
      else setState('TASK_STATE_COMPLETED');
      return task;
    } catch (e) {
      setState('TASK_STATE_FAILED', 'The check could not be completed: ' + (e && e.message || 'error') + '.');
      return task;
    }
  }

  const getTask = params => {
    const t = params && typeof params.id === 'string' ? tasks.get(params.id) : null;
    if (!t) throw new A2AError('TaskNotFound', 'Task not found');
    return t;
  };
  const listTasks = params => {
    let l = [...tasks.values()].reverse();
    if (params && params.contextId) l = l.filter(t => t.contextId === params.contextId);
    if (params && params.status) l = l.filter(t => t.status.state === params.status);
    const size = Math.min(Math.max(parseInt(params && params.pageSize, 10) || 50, 1), 100);
    return { tasks: l.slice(0, size), nextPageToken: '', pageSize: size, totalSize: l.length };
  };
  const cancelTask = params => { const t = getTask(params); throw new A2AError('TaskNotCancelable', 'Task ' + t.id + ' is not cancelable (' + t.status.state + ')'); };

  const methods = {
    SendMessage: async p => ({ task: await sendMessage(p) }),
    GetTask: async p => getTask(p),
    ListTasks: async p => listTasks(p),
    CancelTask: async p => cancelTask(p),
    SendStreamingMessage: async () => { throw new A2AError('UnsupportedOperation', 'Streaming is not supported'); },
    SubscribeToTask: async () => { throw new A2AError('UnsupportedOperation', 'Streaming is not supported'); },
    CreateTaskPushNotificationConfig: async () => { throw new A2AError('PushNotificationNotSupported', 'Push notifications are not supported'); },
    GetTaskPushNotificationConfig: async () => { throw new A2AError('PushNotificationNotSupported', 'Push notifications are not supported'); },
    ListTaskPushNotificationConfigs: async () => { throw new A2AError('PushNotificationNotSupported', 'Push notifications are not supported'); },
    DeleteTaskPushNotificationConfig: async () => { throw new A2AError('PushNotificationNotSupported', 'Push notifications are not supported'); },
    GetExtendedAgentCard: async () => { throw new A2AError('ExtendedAgentCardNotConfigured', 'No extended agent card'); }
  };

  const versionOk = h => { const v = String(h || '').trim(); return !v || /^1\.0(\.\d+)?$/.test(v) || v === '1'; };

  async function rpc(body, headers) {
    let msg;
    try { msg = JSON.parse(body); } catch (e) { return rpcErr(null, 'ParseError', 'Invalid JSON payload'); }
    if (!msg || typeof msg !== 'object' || Array.isArray(msg) || msg.jsonrpc !== '2.0' || typeof msg.method !== 'string') return rpcErr(msg && msg.id, 'InvalidRequest', 'Request payload validation error');
    if (!versionOk(headers['a2a-version'])) return rpcErr(msg.id, 'VersionNotSupported', 'Supported protocol version: ' + A2A_VERSION);
    if (!Object.prototype.hasOwnProperty.call(methods, msg.method)) return rpcErr(msg.id, 'MethodNotFound', 'Method not found');
    try { return { jsonrpc: '2.0', id: msg.id, result: await methods[msg.method](msg.params || {}) }; }
    catch (e) { return e instanceof A2AError ? rpcErr(msg.id, e.a2a, e.detail) : rpcErr(msg.id, 'Internal', 'Internal error'); }
  }
  function rpcErr(id, name, detail) {
    const e = ERR[name];
    return { jsonrpc: '2.0', id: id === undefined ? null : id, error: { code: e[0], message: detail,
      data: [{ '@type': 'type.googleapis.com/google.rpc.ErrorInfo', reason: name.replace(/([a-z])([A-Z])/g, '$1_$2').toUpperCase(), domain: 'a2a-protocol.org' }] } };
  }

  // HTTP binding. Returns [status, contentType, bodyObject]
  async function rest(method, pathname, query, body, headers) {
    const problem = (name, detail) => { const e = ERR[name]; return [e[1], 'application/problem+json',
      { type: 'https://a2a-protocol.org/errors/' + e[2], title: name.replace(/([a-z])([A-Z])/g, '$1 $2'), status: e[1], detail }]; };
    if (!versionOk(headers['a2a-version'] || query['A2A-Version'])) return problem('VersionNotSupported', 'Supported protocol version: ' + A2A_VERSION);
    try {
      if (method === 'POST' && pathname === '/message:send') {
        let b; try { b = JSON.parse(body); } catch (e) { return problem('ParseError', 'Invalid JSON payload'); }
        return [200, MEDIA, { task: await sendMessage(b) }];
      }
      if (method === 'GET' && pathname === '/tasks') return [200, MEDIA, listTasks(query)];
      let m = pathname.match(/^\/tasks\/([^/:]+)$/);
      if (method === 'GET' && m) return [200, MEDIA, getTask({ id: decodeURIComponent(m[1]) })];
      m = pathname.match(/^\/tasks\/([^/:]+):cancel$/);
      if (method === 'POST' && m) return [200, MEDIA, cancelTask({ id: decodeURIComponent(m[1]) })];
      if (/^\/(message:stream|tasks\/[^/]+:subscribe)$/.test(pathname)) return problem('UnsupportedOperation', 'Streaming is not supported');
      if (pathname === '/extendedAgentCard') return problem('ExtendedAgentCardNotConfigured', 'No extended agent card');
      return problem('MethodNotFound', 'Not found');
    } catch (e) { return e instanceof A2AError ? problem(e.a2a, e.detail) : problem('Internal', 'Internal error'); }
  }

  function requestListener(req, res) {
    const send = (status, type, obj, extra) => {
      const s = typeof obj === 'string' ? obj : JSON.stringify(obj);
      res.writeHead(status, Object.assign({ 'Content-Type': type, 'Content-Length': Buffer.byteLength(s), 'X-Content-Type-Options': 'nosniff' }, extra));
      res.end(s);
    };
    let u; try { u = new URL(req.url, 'http://localhost'); } catch (e) { return send(400, 'application/json', { error: 'bad url' }); }
    const pathname = u.pathname, query = Object.fromEntries(u.searchParams);
    if (req.method === 'GET' && (pathname === '/.well-known/agent-card.json' || pathname === '/.well-known/agent.json')) {
      const card = JSON.stringify(agentCard(baseUrl()));
      const etag = '"' + crypto.createHash('sha256').update(card).digest('hex').slice(0, 16) + '"';
      if (req.headers['if-none-match'] === etag) { res.writeHead(304, { ETag: etag }); return res.end(); }
      return send(200, 'application/json', card, { 'Cache-Control': 'public, max-age=300', ETag: etag });
    }
    if (req.method === 'GET' && pathname === '/') return send(200, 'text/plain; charset=utf-8', 'CONTENTUM Check A2A agent. Agent card: /.well-known/agent-card.json\n');
    const isRpc = pathname === '/a2a', isRest = pathname.startsWith('/a2a/v1/') || pathname === '/a2a/v1';
    if (!isRpc && !isRest) return send(404, 'application/json', { error: 'not found' });
    if (req.method === 'POST' && !/^application\/(a2a\+)?json\b/i.test(req.headers['content-type'] || '')) {
      return send(415, 'application/problem+json', { type: 'https://a2a-protocol.org/errors/content-type-not-supported', title: 'Content Type Not Supported', status: 415, detail: 'Use application/json or application/a2a+json' });
    }
    let size = 0; const chunks = [];
    req.on('data', c => { size += c.length; if (size > MAX_BODY) { send(413, 'application/json', { error: 'payload too large' }); req.destroy(); } else chunks.push(c); });
    req.on('end', async () => {
      if (size > MAX_BODY || res.writableEnded) return;
      const body = Buffer.concat(chunks).toString('utf8');
      try {
        if (isRpc) {
          if (req.method !== 'POST') return send(405, 'application/json', { error: 'POST only' }, { Allow: 'POST' });
          return send(200, 'application/json', await rpc(body, req.headers));
        }
        const [s, t, b] = await rest(req.method, pathname.slice('/a2a/v1'.length) || '/', query, body, req.headers);
        return send(s, t, b);
      } catch (e) { return send(500, 'application/json', { error: 'internal error' }); }
    });
  }

  return { requestListener, agentCard: () => agentCard(baseUrl()), rpc, rest, tasks, setBase: u => { bound = u; } };
}

const isLoopback = h => /^(127\.\d+\.\d+\.\d+|::1|localhost)$/i.test(h);

// start the server; resolves with { server, port, host, url }
function serve(opts) {
  const o = Object.assign({ host: '127.0.0.1', port: 8787 }, opts);
  return new Promise((resolve, reject) => {
    const a2a = createA2A(o);
    const server = http.createServer((req, res) => a2a.requestListener(req, res));
    server.requestTimeout = 90000; server.headersTimeout = 15000;
    server.on('error', reject);
    server.listen(o.port, o.host, () => {
      const port = server.address().port;
      const url = `http://${o.host.includes(':') ? '[' + o.host + ']' : o.host}:${port}`;
      a2a.setBase(url);
      resolve({ server, port, host: o.host, url, loopback: isLoopback(o.host), a2a });
    });
  });
}

module.exports = { agentCard, createA2A, serve, isLoopback, A2A_VERSION };
