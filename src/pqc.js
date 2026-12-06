// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Techfunder World AG
'use strict';
// Post-quantum (PQC) readiness of the public surface. Passive: it only reads what a normal client handshake shows.
//   - key exchange: one TLS ClientHello that offers the hybrid ML-KEM groups first (as current browsers do) with an empty
//     key_share list, so a TLS 1.3 server answers with a HelloRetryRequest naming the group it picked. The connection is
//     closed right after the server's first reply: no key is exchanged, no data is sent.
//   - certificates: the chain the server sent in the normal handshake (signature and public-key algorithm, key size, expiry).
//   - SSH (opt-in, CLI only): the server's KEXINIT list on port 22 of one host the user names. No login, no key exchange.
// Pure parsers are exported for tests; the network functions never contact non-public addresses (the caller passes a
// checked IP from src/check.js).

const net = require('net'), crypto = require('crypto');

// TLS supported groups (IANA "TLS Supported Groups" registry)
const GROUPS = {
  0x001d: 'x25519', 0x001e: 'x448', 0x0017: 'secp256r1', 0x0018: 'secp384r1', 0x0019: 'secp521r1',
  0x0100: 'ffdhe2048', 0x0101: 'ffdhe3072',
  0x0200: 'MLKEM512', 0x0201: 'MLKEM768', 0x0202: 'MLKEM1024',
  0x11eb: 'SecP256r1MLKEM768', 0x11ec: 'X25519MLKEM768', 0x11ed: 'SecP384r1MLKEM1024',
  0x6399: 'X25519Kyber768Draft00'
};
const ML_KEM = new Set([0x0200, 0x0201, 0x0202, 0x11eb, 0x11ec, 0x11ed]);
const HYBRID = new Set([0x11eb, 0x11ec, 0x11ed]);
const DRAFT = new Set([0x6399]);
// offer order: standardized hybrids first, then pure ML-KEM, the pre-standard Kyber draft, then classical groups
const OFFER = [0x11ec, 0x11eb, 0x11ed, 0x0201, 0x0202, 0x6399, 0x001d, 0x0017, 0x0018, 0x0019];
const HRR_RANDOM = 'cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c';
const VERSIONS = { 0x0304: 'TLSv1.3', 0x0303: 'TLSv1.2', 0x0302: 'TLSv1.1', 0x0301: 'TLSv1' };
const T = 7000;

const u8 = n => Buffer.from([n & 255]);
const u16 = n => Buffer.from([(n >> 8) & 255, n & 255]);
const u24 = n => Buffer.from([(n >> 16) & 255, (n >> 8) & 255, n & 255]);
const v8 = b => Buffer.concat([u8(b.length), b]);
const v16 = b => Buffer.concat([u16(b.length), b]);
const ext = (type, body) => Buffer.concat([u16(type), v16(body)]);

// one TLS record with a ClientHello for host, offering TLS 1.3 and 1.2, the given groups and no key shares
function clientHello(host, groups, rnd) {
  const r = rnd || crypto.randomBytes(64);
  const suites = [0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8];
  const sigalgs = [0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601, 0x0807];
  const exts = Buffer.concat([
    ext(0x0000, v16(Buffer.concat([u8(0), v16(Buffer.from(host, 'ascii'))]))),   // server_name
    ext(0x000a, v16(Buffer.concat((groups || OFFER).map(u16)))),                    // supported_groups
    ext(0x000b, v8(u8(0))),                                                         // ec_point_formats (TLS 1.2)
    ext(0x000d, v16(Buffer.concat(sigalgs.map(u16)))),                              // signature_algorithms
    ext(0x0010, v16(v8(Buffer.from('http/1.1')))),                                  // ALPN
    ext(0x002b, v8(Buffer.concat([u16(0x0304), u16(0x0303)]))),                     // supported_versions
    ext(0x002d, v8(u8(1))),                                                         // psk_key_exchange_modes
    ext(0x0033, v16(Buffer.alloc(0)))                                               // key_share: empty, the server must pick
  ]);
  const body = Buffer.concat([u16(0x0303), r.subarray(0, 32), v8(r.subarray(32, 64)), v16(Buffer.concat(suites.map(u16))), v8(u8(0)), v16(exts)]);
  const hs = Buffer.concat([u8(1), u24(body.length), body]);
  return Buffer.concat([u8(22), u16(0x0301), v16(hs)]);
}

// Parse the server's first reply (TLS records). Returns
//   { need: true } when more bytes are needed,
//   { kind: 'alert', alert } | { kind: 'hrr' | 'serverhello', version, group, groupName, cipher } | { kind: 'other' }
function parseServerHello(buf) {
  let off = 0; const hs = [];
  while (off + 5 <= buf.length) {
    const type = buf[off], len = buf.readUInt16BE(off + 3);
    if (off + 5 + len > buf.length) break;
    const frag = buf.subarray(off + 5, off + 5 + len); off += 5 + len;
    if (type === 21) return { kind: 'alert', alert: frag.length >= 2 ? frag[1] : null };
    if (type !== 22) return { kind: 'other' };
    hs.push(frag);
    const h = Buffer.concat(hs);
    if (h.length < 4) continue;
    const hlen = h.readUIntBE(1, 3);
    if (h.length < 4 + hlen) continue;
    if (h[0] !== 2) return { kind: 'other' };
    return serverHelloBody(h.subarray(4, 4 + hlen));
  }
  return { need: true };
}
function serverHelloBody(b) {
  try {
    let p = 0;
    const legacy = b.readUInt16BE(p); p += 2;
    const random = b.subarray(p, p + 32).toString('hex'); p += 32;
    p += 1 + b[p];
    const cipher = b.readUInt16BE(p); p += 2;
    p += 1;
    let version = legacy, group = null;
    if (p + 2 <= b.length) {
      const end = p + 2 + b.readUInt16BE(p); p += 2;
      while (p + 4 <= end) {
        const et = b.readUInt16BE(p), el = b.readUInt16BE(p + 2), ed = b.subarray(p + 4, p + 4 + el); p += 4 + el;
        if (et === 0x002b && el >= 2) version = ed.readUInt16BE(0);
        if (et === 0x0033 && el >= 2) group = ed.readUInt16BE(0);
      }
    }
    return { kind: random === HRR_RANDOM ? 'hrr' : 'serverhello', version: VERSIONS[version] || '0x' + version.toString(16), group,
      groupName: group == null ? null : (GROUPS[group] || '0x' + group.toString(16).padStart(4, '0')), cipher: '0x' + cipher.toString(16).padStart(4, '0') };
  } catch (e) { return { kind: 'other' }; }
}

// what the key-exchange probe means; null group with TLS 1.3 cannot happen in a valid reply
function kexSummary(p) {
  if (!p || !p.ok) return { probed: false, error: p ? p.error || 'no answer' : 'not run' };
  const tls13 = p.version === 'TLSv1.3';
  const g = p.group;
  return {
    probed: true, tls13, version: p.version, group: tls13 ? p.groupName : null,
    mlkem: tls13 && ML_KEM.has(g), hybrid: tls13 && HYBRID.has(g), draftKyber: tls13 && DRAFT.has(g)
  };
}

// network: one ClientHello, read the first server reply, close
function kexProbe(ip, host, timeout) {
  return new Promise(resolve => {
    let done = false, buf = Buffer.alloc(0), s;
    const fin = v => { if (done) return; done = true; try { s.destroy(); } catch (e) { /* closed */ } resolve(v); };
    try { s = net.connect({ host: ip, port: 443, timeout: timeout || T }); } catch (e) { return resolve({ ok: false, error: e.code || e.message }); }
    s.on('connect', () => s.write(clientHello(host)));
    s.on('data', d => {
      buf = Buffer.concat([buf, d]);
      if (buf.length > 65536) return fin({ ok: false, error: 'reply too large' });
      const r = parseServerHello(buf);
      if (r.need) return;
      if (r.kind === 'hrr' || r.kind === 'serverhello') return fin(Object.assign({ ok: true }, r));
      fin({ ok: false, error: r.kind === 'alert' ? 'alert ' + r.alert : 'unexpected reply' });
    });
    s.on('timeout', () => fin({ ok: false, error: 'timeout' }));
    s.on('error', e => fin({ ok: false, error: e.code || e.message }));
    s.on('end', () => fin({ ok: false, error: 'closed' }));
  });
}

// ---- certificates: a small DER reader, enough for algorithm identifiers, key size and validity ----
function tlv(b, p) {
  const tag = b[p]; let len = b[p + 1], q = p + 2;
  if (len & 0x80) { const n = len & 0x7f; if (n < 1 || n > 4) throw new Error('bad length'); len = 0; for (let i = 0; i < n; i++) len = len * 256 + b[q + i]; q += n; }
  if (q + len > b.length) throw new Error('truncated');
  return { tag, start: q, end: q + len, next: q + len };
}
const kids = (b, t) => { const out = []; for (let p = t.start; p < t.end;) { const c = tlv(b, p); out.push(c); p = c.next; } return out; };
function oid(b, t) {
  const v = b.subarray(t.start, t.end); const parts = [Math.floor(v[0] / 40), v[0] % 40]; let n = 0;
  for (let i = 1; i < v.length; i++) { n = n * 128 + (v[i] & 0x7f); if (!(v[i] & 0x80)) { parts.push(n); n = 0; } }
  return parts.join('.');
}
function time(b, t) {
  const s = b.subarray(t.start, t.end).toString('ascii');
  const m = t.tag === 0x17 ? s.match(/^(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})?Z$/) : s.match(/^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})?Z$/);
  if (!m) return null;
  const y = t.tag === 0x17 ? (Number(m[1]) >= 50 ? 1900 : 2000) + Number(m[1]) : Number(m[1]);
  return new Date(Date.UTC(y, m[2] - 1, m[3], m[4], m[5], m[6] || 0)).toISOString();
}
function cn(b, name) {
  for (const set of kids(b, name)) for (const atv of kids(b, set)) {
    const [o, v] = kids(b, atv);
    if (o && v && oid(b, o) === '2.5.4.3') return b.subarray(v.start, v.end).toString('utf8').slice(0, 80);
  }
  return '';
}

// public-key and signature algorithm names by OID
const KEY = {
  '1.2.840.113549.1.1.1': 'RSA', '1.2.840.113549.1.1.10': 'RSA-PSS', '1.2.840.10045.2.1': 'ECDSA', '1.3.101.112': 'Ed25519', '1.3.101.113': 'Ed448',
  '2.16.840.1.101.3.4.3.17': 'ML-DSA-44', '2.16.840.1.101.3.4.3.18': 'ML-DSA-65', '2.16.840.1.101.3.4.3.19': 'ML-DSA-87'
};
const SIG = {
  '1.2.840.113549.1.1.5': 'sha1WithRSAEncryption', '1.2.840.113549.1.1.4': 'md5WithRSAEncryption', '1.2.840.113549.1.1.11': 'sha256WithRSAEncryption',
  '1.2.840.113549.1.1.12': 'sha384WithRSAEncryption', '1.2.840.113549.1.1.13': 'sha512WithRSAEncryption', '1.2.840.113549.1.1.10': 'RSASSA-PSS',
  '1.2.840.10045.4.1': 'ecdsa-with-SHA1', '1.2.840.10045.4.3.2': 'ecdsa-with-SHA256', '1.2.840.10045.4.3.3': 'ecdsa-with-SHA384', '1.2.840.10045.4.3.4': 'ecdsa-with-SHA512',
  '1.3.101.112': 'Ed25519', '1.3.101.113': 'Ed448',
  '2.16.840.1.101.3.4.3.17': 'ML-DSA-44', '2.16.840.1.101.3.4.3.18': 'ML-DSA-65', '2.16.840.1.101.3.4.3.19': 'ML-DSA-87'
};
// SLH-DSA (FIPS 205): 2.16.840.1.101.3.4.3.20 to .31
for (let i = 20; i <= 31; i++) { KEY['2.16.840.1.101.3.4.3.' + i] = 'SLH-DSA'; SIG['2.16.840.1.101.3.4.3.' + i] = 'SLH-DSA'; }
const CURVE = { '1.2.840.10045.3.1.7': 'P-256', '1.3.132.0.34': 'P-384', '1.3.132.0.35': 'P-521' };
const CURVE_BITS = { 'P-256': 256, 'P-384': 384, 'P-521': 521 };
const PQ = name => /^(ML-DSA|SLH-DSA)/.test(name || '');

// certInfo(der Buffer) -> { subject, issuer, notAfter, keyAlg, keyBits, curve, sigAlg, selfSigned, quantumSafe, weak }
function certInfo(der) {
  const b = Buffer.from(der);
  const cert = tlv(b, 0); const [tbs, sigAlgSeq] = kids(b, cert);
  const f = kids(b, tbs); let i = 0;
  if (f[0].tag === 0xa0) i++;
  i++;                                   // serial
  i++;                                   // signature (inner)
  const issuer = f[i++], validity = f[i++], subject = f[i++], spki = f[i++];
  const sigOid = oid(b, kids(b, sigAlgSeq)[0]);
  const [algSeq, bits] = kids(b, spki); const alg = kids(b, algSeq);
  const keyOid = oid(b, alg[0]);
  const keyAlg = KEY[keyOid] || keyOid;
  let keyBits = null, curve = null;
  if (keyAlg === 'ECDSA' && alg[1] && alg[1].tag === 0x06) { curve = CURVE[oid(b, alg[1])] || oid(b, alg[1]); keyBits = CURVE_BITS[curve] || null; }
  else if (keyAlg === 'RSA' || keyAlg === 'RSA-PSS') {
    const rsa = tlv(b, bits.start + 1); const mod = kids(b, rsa)[0];
    let s = mod.start; while (s < mod.end && b[s] === 0) s++;
    keyBits = (mod.end - s) * 8 - (s < mod.end ? Math.clz32(b[s]) - 24 : 0);
  } else if (keyAlg === 'Ed25519') keyBits = 256; else if (keyAlg === 'Ed448') keyBits = 448;
  const v = kids(b, validity);
  const sigAlg = SIG[sigOid] || sigOid;
  const iss = cn(b, issuer), sub = cn(b, subject);
  const weak = (/^RSA/.test(keyAlg) && keyBits != null && keyBits < 2048) || (keyAlg === 'ECDSA' && keyBits != null && keyBits < 256) || /sha1|md5/i.test(sigAlg);
  return { subject: sub, issuer: iss, notAfter: v[1] ? time(b, v[1]) : null, keyAlg, keyBits, curve, sigAlg,
    selfSigned: b.subarray(issuer.start - 2, issuer.end).equals(b.subarray(subject.start - 2, subject.end)), quantumSafe: PQ(keyAlg) && PQ(sigAlg), weak };
}

function chainInfo(ders) {
  const out = [];
  for (const d of (ders || []).slice(0, 5)) { try { out.push(certInfo(d)); } catch (e) { out.push({ error: 'unparsable certificate' }); } }
  return out;
}

// ---- SSH (RFC 4253): banner, then the server's KEXINIT name-lists ----
const SSH_PQ = ['mlkem768x25519-sha256', 'sntrup761x25519-sha512', 'sntrup761x25519-sha512@openssh.com'];
function parseKexInit(buf) {
  if (buf.length < 6) return { need: true };
  const plen = buf.readUInt32BE(0);
  if (plen > 35000) return { error: 'bad packet' };
  if (buf.length < 4 + plen) return { need: true };
  const pad = buf[4]; const payload = buf.subarray(5, 4 + plen - pad);
  if (payload[0] !== 20) return { error: 'not KEXINIT' };
  let p = 17; const lists = [];
  for (let i = 0; i < 2; i++) { const l = payload.readUInt32BE(p); lists.push(payload.subarray(p + 4, p + 4 + l).toString('ascii').split(',').filter(Boolean)); p += 4 + l; }
  return { kex: lists[0], hostKey: lists[1] };
}
function sshSummary(p) {
  if (!p || !p.ok) return { probed: false, error: p ? p.error || 'no answer' : 'not run' };
  const kex = p.kex.filter(k => !/^ext-info-|^kex-strict-/.test(k));
  return { probed: true, host: p.host, banner: p.banner, pqKex: kex.filter(k => SSH_PQ.includes(k)), kex: kex.slice(0, 20), hostKey: p.hostKey.slice(0, 12) };
}
function sshProbe(ip, host, timeout) {
  return new Promise(resolve => {
    let done = false, buf = Buffer.alloc(0), banner = null, s;
    const fin = v => { if (done) return; done = true; try { s.destroy(); } catch (e) { /* closed */ } resolve(Object.assign({ host }, v)); };
    try { s = net.connect({ host: ip, port: 22, timeout: timeout || T }); } catch (e) { return resolve({ ok: false, error: e.code || e.message }); }
    s.on('connect', () => s.write('SSH-2.0-CONTENTUM-Check\r\n'));
    s.on('data', d => {
      buf = Buffer.concat([buf, d]);
      if (buf.length > 40000) return fin({ ok: false, error: 'reply too large' });
      while (banner == null) {
        const nl = buf.indexOf(10); if (nl < 0) return;
        const line = buf.subarray(0, nl).toString('ascii').replace(/\r$/, ''); buf = buf.subarray(nl + 1);
        if (line.startsWith('SSH-')) { if (!/^SSH-(2\.0|1\.99)-/.test(line)) return fin({ ok: false, error: 'not SSH 2' }); banner = line.slice(0, 80); }
      }
      const k = parseKexInit(buf);
      if (k.need) return;
      if (k.error) return fin({ ok: false, error: k.error });
      fin({ ok: true, banner, kex: k.kex, hostKey: k.hostKey });
    });
    s.on('timeout', () => fin({ ok: false, error: 'timeout' }));
    s.on('error', e => fin({ ok: false, error: e.code || e.message }));
    s.on('end', () => fin({ ok: false, error: 'closed' }));
  });
}

// ---- assessment: raw PQC checks and the PQC readiness score (separate from the main score) ----
const PQC_WEIGHTS = { pqc_kex: 3, pqc_cert: 1, pqc_ssh: 1 };
function assess(x) {
  const checks = [];
  const add = (id, status, data) => checks.push({ id, group: 'tls', status, data });
  const k = kexSummary(x.kex);
  if (k.probed) {
    const data = { version: k.version, group: k.group, offered: OFFER.map(g => GROUPS[g]) };
    if (!k.tls13) add('pqc_kex', 'fail', data);
    else if (k.mlkem) add('pqc_kex', 'pass', Object.assign(data, { hybrid: k.hybrid }));
    else add('pqc_kex', 'warn', Object.assign(data, { draftKyber: k.draftKyber }));
  }
  const certs = chainInfo(x.chain);
  const served = certs.filter((c, i) => !c.error && (i === 0 || !c.selfSigned));   // a trust-store root is not served by the site
  if (served.length) {
    const status = served.some(c => c.weak) ? 'fail' : served.every(c => c.quantumSafe) ? 'pass' : 'warn';
    add('pqc_cert', status, { leaf: served[0], chain: served.map(c => ({ subject: c.subject, keyAlg: c.keyAlg, keyBits: c.keyBits, curve: c.curve, sigAlg: c.sigAlg, notAfter: c.notAfter })) });
  }
  const s = x.ssh ? sshSummary(x.ssh) : null;
  if (s && s.probed) add('pqc_ssh', s.pqKex.length ? 'pass' : 'warn', s);
  let got = 0, max = 0;
  for (const c of checks) { const w = PQC_WEIGHTS[c.id]; max += w; got += w * (c.status === 'pass' ? 1 : c.status === 'warn' ? 0.5 : 0); }
  const score = max ? Math.round(100 * got / max) : null;
  return {
    score, grade: score == null ? null : score >= 90 ? 'A' : score >= 75 ? 'B' : score >= 60 ? 'C' : score >= 40 ? 'D' : 'E',
    keyExchange: k, certificates: certs, ssh: s, checks
  };
}

module.exports = { GROUPS, OFFER, ML_KEM, HYBRID, SSH_PQ, PQC_WEIGHTS, clientHello, parseServerHello, kexSummary, kexProbe, certInfo, chainInfo,
  parseKexInit, sshSummary, sshProbe, assess };
