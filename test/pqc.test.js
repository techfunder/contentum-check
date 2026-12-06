// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Techfunder World AG
'use strict';
// Post-quantum readiness: pure parsers and the report section. Network-free; TLS and SSH replies are built byte by byte.
const test = require('node:test'); const assert = require('node:assert');
const fs = require('fs'), path = require('path');
const pqc = require('../src/pqc');
const findings = require('../src/findings');
const { summaryText } = require('../src/agent');
const { ownerReport } = require('../src/ownerreport');
const { validate } = require('./helpers/validate');
const { complete } = require('./helpers/fixtures');
const schema = require('../schema/result.v1.schema.json');
const certs = require('./fixtures/pqc-certs.json');
const der = k => Buffer.from(certs[k], 'base64');

const u16 = n => Buffer.from([(n >> 8) & 255, n & 255]);
const HRR = Buffer.from('cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c', 'hex');
// a ServerHello (or HelloRetryRequest) record with optional supported_versions and key_share extensions
function serverHello({ hrr, version, group, legacy, split }) {
  const exts = [];
  if (version) exts.push(Buffer.concat([u16(0x002b), u16(2), u16(version)]));
  if (group != null) exts.push(Buffer.concat([u16(0x0033), u16(2), u16(group)]));
  const e = Buffer.concat(exts);
  const body = Buffer.concat([u16(legacy || 0x0303), hrr ? HRR : Buffer.alloc(32, 7), Buffer.from([0]), u16(0x1301), Buffer.from([0]), u16(e.length), e]);
  const hs = Buffer.concat([Buffer.from([2, 0, (body.length >> 8) & 255, body.length & 255]), body]);
  if (!split) return Buffer.concat([Buffer.from([22, 3, 3]), u16(hs.length), hs]);
  const a = hs.subarray(0, 10), b = hs.subarray(10);   // one handshake message over two records
  return Buffer.concat([Buffer.from([22, 3, 3]), u16(a.length), a, Buffer.from([22, 3, 3]), u16(b.length), b]);
}

test('ClientHello offers the ML-KEM hybrids first, TLS 1.3 and 1.2, and an empty key_share', () => {
  const ch = pqc.clientHello('example.org', null, Buffer.alloc(64, 1));
  assert.strictEqual(ch[0], 22); assert.strictEqual(ch.readUInt16BE(3), ch.length - 5); assert.strictEqual(ch[5], 1);
  const hex = ch.toString('hex');
  assert.ok(hex.includes('000a0016' + '0014' + '11ec11eb11ed'), 'supported_groups starts with X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024');
  assert.ok(hex.includes('002b0005040304' + '0303'), 'supported_versions 1.3, 1.2');
  assert.ok(hex.endsWith('003300020000'), 'key_share with an empty list');
  assert.ok(ch.includes(Buffer.from('example.org')));
  assert.deepStrictEqual(pqc.OFFER.slice(0, 3).map(g => pqc.GROUPS[g]), ['X25519MLKEM768', 'SecP256r1MLKEM768', 'SecP384r1MLKEM1024']);
});

test('HelloRetryRequest naming X25519MLKEM768: hybrid post-quantum key exchange', () => {
  const r = pqc.parseServerHello(serverHello({ hrr: true, version: 0x0304, group: 0x11ec }));
  assert.strictEqual(r.kind, 'hrr'); assert.strictEqual(r.version, 'TLSv1.3'); assert.strictEqual(r.groupName, 'X25519MLKEM768');
  const k = pqc.kexSummary(Object.assign({ ok: true }, r));
  assert.deepStrictEqual([k.tls13, k.mlkem, k.hybrid, k.draftKyber], [true, true, true, false]);
});

test('classical x25519, the Kyber draft, TLS 1.2 only, split records, alerts and partial replies', () => {
  const cl = pqc.kexSummary(Object.assign({ ok: true }, pqc.parseServerHello(serverHello({ hrr: true, version: 0x0304, group: 0x001d }))));
  assert.deepStrictEqual([cl.tls13, cl.group, cl.mlkem], [true, 'x25519', false]);
  const dr = pqc.kexSummary(Object.assign({ ok: true }, pqc.parseServerHello(serverHello({ hrr: true, version: 0x0304, group: 0x6399 }))));
  assert.deepStrictEqual([dr.mlkem, dr.draftKyber, dr.group], [false, true, 'X25519Kyber768Draft00']);
  const t12 = pqc.parseServerHello(serverHello({}));
  assert.strictEqual(t12.kind, 'serverhello'); assert.strictEqual(t12.version, 'TLSv1.2');
  assert.strictEqual(pqc.kexSummary(Object.assign({ ok: true }, t12)).tls13, false);
  assert.strictEqual(pqc.parseServerHello(serverHello({ hrr: true, version: 0x0304, group: 0x11ec, split: true })).groupName, 'X25519MLKEM768');
  assert.deepStrictEqual(pqc.parseServerHello(Buffer.from([21, 3, 3, 0, 2, 2, 40])), { kind: 'alert', alert: 40 });
  assert.deepStrictEqual(pqc.parseServerHello(serverHello({ hrr: true, version: 0x0304, group: 0x11ec }).subarray(0, 20)), { need: true });
  assert.strictEqual(pqc.kexSummary({ ok: false, error: 'timeout' }).probed, false);
});

test('certificate parser: algorithm, key size, signature, expiry; ML-DSA counts as quantum-safe', () => {
  const r = pqc.certInfo(der('rsa2048'));
  assert.deepStrictEqual([r.keyAlg, r.keyBits, r.sigAlg, r.quantumSafe, r.weak, r.selfSigned], ['RSA', 2048, 'sha256WithRSAEncryption', false, false, true]);
  assert.match(r.notAfter, /^\d{4}-\d{2}-\d{2}T/); assert.strictEqual(r.subject, 'rsa2048.test');
  const e = pqc.certInfo(der('ecp384'));
  assert.deepStrictEqual([e.keyAlg, e.curve, e.keyBits, e.sigAlg], ['ECDSA', 'P-384', 384, 'ecdsa-with-SHA384']);
  const m = pqc.certInfo(der('mldsa65'));
  assert.deepStrictEqual([m.keyAlg, m.sigAlg, m.quantumSafe], ['ML-DSA-65', 'ML-DSA-65', true]);
  const w = pqc.certInfo(der('rsa1024sha1'));
  assert.deepStrictEqual([w.keyBits, w.sigAlg, w.weak], [1024, 'sha1WithRSAEncryption', true]);
  assert.strictEqual(pqc.certInfo(der('ed25519')).keyAlg, 'Ed25519');
  assert.deepStrictEqual(pqc.chainInfo([Buffer.from([0x30, 0x82, 0xff])]), [{ error: 'unparsable certificate' }]);
});

const hrr = g => Object.assign({ ok: true }, pqc.parseServerHello(serverHello({ hrr: true, version: 0x0304, group: g })));
test('assessment: statuses and the separate PQC score', () => {
  const a = pqc.assess({ kex: hrr(0x11ec), chain: [der('ecp384')] });
  assert.deepStrictEqual(a.checks.map(c => [c.id, c.status]), [['pqc_kex', 'pass'], ['pqc_cert', 'warn']]);
  assert.strictEqual(a.score, 88); assert.strictEqual(a.grade, 'B');
  const b = pqc.assess({ kex: hrr(0x001d), chain: [der('rsa2048')] });
  assert.deepStrictEqual(b.checks.map(c => c.status), ['warn', 'warn']); assert.strictEqual(b.score, 50);
  const c = pqc.assess({ kex: Object.assign({ ok: true }, pqc.parseServerHello(serverHello({}))), chain: [der('rsa1024sha1')] });
  assert.deepStrictEqual(c.checks.map(x => x.status), ['fail', 'fail']); assert.strictEqual(c.score, 0);
  assert.strictEqual(pqc.assess({ kex: hrr(0x11ec), chain: [der('mldsa65')] }).score, 100);
  const none = pqc.assess({ kex: { ok: false, error: 'timeout' }, chain: null });
  assert.deepStrictEqual([none.checks.length, none.score, none.keyExchange.probed], [0, null, false]);
});

// SSH binary packet with a KEXINIT payload
function kexinit(kex, hostKey) {
  const nl = s => Buffer.concat([Buffer.from([0, 0, (s.length >> 8) & 255, s.length & 255]), Buffer.from(s)]);
  const payload = Buffer.concat([Buffer.from([20]), Buffer.alloc(16, 9), nl(kex), nl(hostKey), ...Array(8).fill(nl('none')), Buffer.from([0, 0, 0, 0, 0])]);
  const pad = 8 - ((payload.length + 5) % 8) + 4;
  const len = 1 + payload.length + pad;
  return Buffer.concat([Buffer.from([0, 0, (len >> 8) & 255, len & 255, pad]), payload, Buffer.alloc(pad)]);
}
test('SSH KEXINIT: post-quantum key exchange names are recognized', () => {
  const k = pqc.parseKexInit(kexinit('mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,curve25519-sha256,ext-info-s', 'ssh-ed25519,rsa-sha2-512'));
  assert.deepStrictEqual(k.hostKey, ['ssh-ed25519', 'rsa-sha2-512']);
  const s = pqc.sshSummary(Object.assign({ ok: true, host: 'ssh.example.org', banner: 'SSH-2.0-OpenSSH_10.0' }, k));
  assert.deepStrictEqual(s.pqKex, ['mlkem768x25519-sha256', 'sntrup761x25519-sha512@openssh.com']);
  assert.ok(!s.kex.includes('ext-info-s'));
  const a = pqc.assess({ ssh: Object.assign({ ok: true, host: 'h', banner: 'b' }, pqc.parseKexInit(kexinit('curve25519-sha256', 'ssh-ed25519'))) });
  assert.deepStrictEqual(a.checks.map(c => [c.id, c.status]), [['pqc_ssh', 'warn']]);
  assert.deepStrictEqual(pqc.parseKexInit(kexinit('a', 'b').subarray(0, 10)), { need: true });
});

test('report: PQC section comes first, validates, and leaves findings, summary counts and score untouched', () => {
  const raw = complete('example.org');
  const before = findings.report(raw);
  const withPqc = findings.report(Object.assign({}, raw, { pqc: pqc.assess({ kex: hrr(0x001d), chain: [der('rsa2048')] }) }));
  assert.deepStrictEqual(validate(schema, withPqc), []);
  assert.strictEqual(withPqc.score, before.score); assert.strictEqual(withPqc.grade, before.grade);
  assert.deepStrictEqual(withPqc.findings, before.findings);
  for (const k of ['pass', 'warn', 'fail', 'topIssues']) assert.deepStrictEqual(withPqc.summary[k], before.summary[k]);
  assert.deepStrictEqual(withPqc.summary.pqc, { score: 50, grade: 'D' });
  const keys = Object.keys(withPqc); assert.ok(keys.indexOf('pqc') < keys.indexOf('findings'));
  assert.ok(!('pqc' in before));
  assert.deepStrictEqual(withPqc.pqc.findings.map(f => [f.id, f.severity]), [['pqc_kex', 'medium'], ['pqc_cert', 'low']]);
  assert.ok(withPqc.pqc.references.includes('https://csrc.nist.gov/pubs/ir/8547/final'));
  assert.match(summaryText(withPqc), /^example\.org: PQC readiness 50\/100, grade D \(key exchange x25519\)\. score of all checks/);
  assert.strictEqual(summaryText(before), summaryText(findings.report(raw)));
  const md = ownerReport(withPqc, { format: 'md' });
  assert.ok(md.indexOf('## Post-quantum readiness (PQC)') < md.indexOf('## In plain English'));
  const de = ownerReport(withPqc, { format: 'html', lang: 'de' });
  assert.match(de, /Post-Quanten-Bereitschaft \(PQC\)/);
});

test('PQC texts cite real standards and promise nothing', () => {
  for (const id of ['pqc_kex', 'pqc_cert', 'pqc_ssh']) {
    const c = findings.CATALOG[id];
    assert.ok(c.refs.every(u => /^https:\/\/(csrc\.nist\.gov|datatracker\.ietf\.org|digital-strategy\.ec\.europa\.eu|www\.openssh\.com)\//.test(u)), id);
    for (const st of ['pass', 'warn', 'fail']) assert.ok(c.text[st]({ group: 'x25519', version: 'TLSv1.2', pqKex: [], leaf: {}, chain: [] }).length > 30, id + st);
  }
  assert.ok(fs.existsSync(path.join(__dirname, '..', 'src', 'pqc.js')));
});
