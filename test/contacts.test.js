// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Techfunder World AG
'use strict';
const test = require('node:test'); const assert = require('node:assert');
const c = require('../src/contacts');

const resolver = (o) => ({
  resolveMx: async () => o.mx || [], resolveTxt: async () => o.txt || [], resolveSoa: async () => o.soa || null
});
const boot = { services: [[['org', 'net'], ['http://rdap.example-registry.test/']], [['de'], ['https://rdap.denic.example/']]] };

test('security.txt: mail and https contacts kept, phone numbers and junk dropped, expiry read', () => {
  const p = c.parseSecurityTxt('Contact: mailto:sec@example.org?subject=x\nContact: tel:+000000\nContact: https://example.org/report\nContact: javascript:alert(1)\nExpires: 2999-01-01T00:00:00Z\nPolicy: https://example.org/policy\n');
  assert.deepStrictEqual(p.contacts, [{ kind: 'email', value: 'sec@example.org' }, { kind: 'url', value: 'https://example.org/report' }]);
  assert.strictEqual(p.expired, false); assert.strictEqual(p.expires, '2999-01-01'); assert.deepStrictEqual(p.policy, ['https://example.org/policy']);
  assert.strictEqual(c.parseSecurityTxt('Contact: mailto:a@b.org\nExpires: 2001-01-01T00:00:00Z').expired, true);
});
test('DMARC rua/ruf parsing strips size limits and keeps only valid addresses', () => {
  assert.deepStrictEqual(c.parseDmarcAddresses('v=DMARC1; p=none; rua=mailto:a@x.org!10m, mailto:b@y.org; ruf=mailto:not-an-address'), [{ tag: 'rua', value: 'a@x.org' }, { tag: 'rua', value: 'b@y.org' }]);
  assert.deepStrictEqual(c.parseDmarcAddresses('v=DMARC1; p=none'), []);
});
test('SOA RNAME becomes an address; escaped dots stay in the local part', () => {
  assert.strictEqual(c.soaEmail('hostmaster.example.org.'), 'hostmaster@example.org');
  assert.strictEqual(c.soaEmail('first\\.last.example.org'), 'first.last@example.org');
  assert.strictEqual(c.soaEmail(''), null); assert.strictEqual(c.soaEmail('nodots'), null);
});
test('registrable domain handles common two-level suffixes', () => {
  assert.strictEqual(c.registrable('mx1.mail.example.co.uk'), 'example.co.uk'); assert.strictEqual(c.registrable('a.b.example.org.'), 'example.org');
});
test('RDAP: registrar and dates are read, registrar abuse contact is never an owner contact, redacted mail ignored', () => {
  const j = { events: [{ eventAction: 'registration', eventDate: '2010-05-01T00:00:00Z' }, { eventAction: 'expiration', eventDate: '2030-05-01T00:00:00Z' }], entities: [
    { roles: ['registrar'], vcardArray: ['vcard', [['fn', {}, 'text', 'Example Registrar']]], entities: [{ roles: ['abuse'], vcardArray: ['vcard', [['email', {}, 'text', 'abuse@registrar.test']]] }] },
    { roles: ['registrant'], vcardArray: ['vcard', [['email', {}, 'text', 'owner@example.org']]] },
    { roles: ['technical'], vcardArray: ['vcard', [['email', {}, 'text', 'Please query the RDDS service of the Registrar of Record']]] },
    { roles: ['administrative'], vcardArray: ['vcard', [['email', {}, 'text', 'redacted@privacy.test']]] }
  ] };
  assert.deepStrictEqual(c.parseRdap(j), { registrar: 'Example Registrar', registeredOn: '2010-05-01', expiresOn: '2030-05-01', emails: [{ value: 'owner@example.org', role: 'registrant' }] });
  assert.deepStrictEqual(c.parseRdap(null).emails, []);
});
test('RDAP bootstrap: https only, http upgraded', () => {
  assert.strictEqual(c.rdapBase(boot, 'example.org'), 'https://rdap.example-registry.test/');
  assert.strictEqual(c.rdapBase(boot, 'example.de'), 'https://rdap.denic.example/');
  assert.strictEqual(c.rdapBase(boot, 'example.xyz'), null);
});
test('discover: published security.txt contact is recommended; DMARC third party is flagged as not the owner', async () => {
  const urls = [];
  const r = await c.discover('example.org', {
    resolver: resolver({ mx: [{ priority: 10, exchange: 'aspmx.l.google.com' }], txt: [['v=DMARC1; p=none; rua=mailto:abc@dmarc-processor.example, mailto:dmarc@example.org']], soa: { hostmaster: 'dns-admin.example.org' } }),
    fetchSecurityTxt: async () => 'Contact: mailto:security@example.org\nExpires: 2999-01-01T00:00:00Z',
    fetchJson: async (u) => { urls.push(u); return u.endsWith('dns.json') ? boot : { events: [], entities: [] }; }
  });
  assert.deepStrictEqual(r.recommended, { kind: 'email', value: 'security@example.org', source: 'security.txt' });
  assert.deepStrictEqual(urls, ['https://data.iana.org/rdap/dns.json', 'https://rdap.example-registry.test/domain/example.org']);
  const third = r.contacts.find(x => x.value === 'abc@dmarc-processor.example'); assert.match(third.note, /not the owner/);
  assert.match(r.contacts.find(x => x.value === 'dmarc@example.org').note, /own domain/);
  assert.strictEqual(r.mail.provider, 'google.com'); assert.strictEqual(r.mail.receives, true);
  assert.strictEqual(r.contacts.filter(x => x.value === 'security@example.org').length, 1);   // the convention candidate does not duplicate a published address
  assert.ok(!JSON.stringify(r).includes('tel:'));
});
test('discover: nothing published means no recommendation and no invented address', async () => {
  const r = await c.discover('example.org', { resolver: resolver({}), fetchSecurityTxt: async () => null, fetchJson: async () => null });
  assert.strictEqual(r.recommended, null); assert.deepStrictEqual(r.contacts, []);
  assert.ok(r.notes.some(n => /No security\.txt/.test(n)));
});
test('discover: a failing source does not break the others', async () => {
  const bad = { resolveMx: async () => { throw new Error('x'); }, resolveTxt: async () => { throw new Error('x'); }, resolveSoa: async () => { throw new Error('x'); } };
  const r = await c.discover('example.org', { resolver: bad, fetchSecurityTxt: async () => { throw new Error('boom'); }, fetchJson: async () => { throw new Error('boom'); } });
  assert.strictEqual(r.recommended, null);
});
test('discover: own-domain DMARC address is the fallback recommendation', async () => {
  const r = await c.discover('example.org', { resolver: resolver({ txt: [['v=DMARC1; p=none; rua=mailto:dmarc@example.org']] }), fetchSecurityTxt: async () => null, fetchJson: async () => null });
  assert.deepStrictEqual(r.recommended, { kind: 'email', value: 'dmarc@example.org', source: 'dmarc-rua' });
});
test('discover: security@ convention is only a candidate, never recommended, and only when the domain receives mail', async () => {
  const r = await c.discover('example.org', { resolver: resolver({ mx: [{ priority: 5, exchange: 'mail.example.org' }] }), fetchSecurityTxt: async () => null, fetchJson: async () => null });
  const cand = r.contacts.find(x => x.source === 'convention');
  assert.strictEqual(cand.confidence, 'candidate'); assert.strictEqual(cand.value, 'security@example.org'); assert.strictEqual(r.recommended, null); assert.strictEqual(r.mail.provider, null);
  assert.ok(!(await c.discover('example.org', { resolver: resolver({}), fetchSecurityTxt: async () => null, fetchJson: async () => null })).contacts.some(x => x.source === 'convention'));
});
