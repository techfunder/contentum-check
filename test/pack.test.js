// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Techfunder World AG
'use strict';
const test = require('node:test'); const assert = require('node:assert');
const fs = require('fs'), os = require('os'), path = require('path'), cp = require('child_process');
const pack = require('../src/pack');
const { complete, blocked } = require('./helpers/fixtures');
const bin = path.join(__dirname, '..', 'bin', 'contentum-check.js');
const tmp = () => fs.mkdtempSync(path.join(os.tmpdir(), 'cc-pack-'));

test('pack builds result and owner reports from one run, and nothing about contacts or outreach', async () => {
  const b = await pack.build('example.org', {}, { run: async d => complete(d) });
  assert.deepStrictEqual(Object.keys(b.files).sort(), ['report.html', 'report.md', 'result.json']);
  assert.strictEqual(JSON.parse(b.files['result.json']).domain, 'example.org');
  assert.ok(!('contacts' in b) && !('outreach' in b));
});
test('pack of a refused domain writes the explanation only', async () => {
  const b = await pack.build('example.org', {}, { run: async d => blocked(d) });
  assert.deepStrictEqual(Object.keys(b.files).sort(), ['report.html', 'report.md', 'result.json']);
});
test('write creates the directory and refuses to overwrite', async () => {
  const dir = path.join(tmp(), 'out');
  const b = await pack.build('example.org', {}, { run: async d => complete(d) });
  const written = pack.write(dir, b.files); assert.strictEqual(written.length, 3);
  assert.ok(fs.readFileSync(path.join(dir, 'report.md'), 'utf8').startsWith('# Security check: example.org'));
  assert.throws(() => pack.write(dir, b.files), /refusing to overwrite/);
});
test('CLI: invalid combinations and values exit 2 before any network use', () => {
  const run = (...a) => cp.spawnSync(process.execPath, [bin, ...a], { encoding: 'utf8', timeout: 10000 });
  let r = run('example.org', '--report', 'pdf'); assert.strictEqual(r.status, 2); assert.match(r.stderr, /md or html/);
  r = run('example.org', '--report', 'md', '--pack', 'x'); assert.strictEqual(r.status, 2); assert.match(r.stderr, /choose one/);
  for (const flag of ['--contacts', '--outreach']) { r = run('example.org', flag); assert.strictEqual(r.status, 2); assert.match(r.stderr, /partner service on contentum\.com/); }
  assert.ok(!/--contacts|--outreach/.test(run('--help').stderr.replace(/Owner contact discovery[^\n]*\n/, '')));
  r = run('example.org', '--out', 'x.txt'); assert.strictEqual(r.status, 2);
  r = run('--report', 'md', 'localhost'); assert.strictEqual(r.status, 2); assert.match(r.stderr, /not a public domain/);
  r = run('example.org', '--pack'); assert.strictEqual(r.status, 2); assert.match(r.stderr, /needs a value/);
  assert.match(run('--help').stderr, /--report md\|html/);
});
test('CLI: a value after an option is not mistaken for the domain', () => {
  const r = cp.spawnSync(process.execPath, [bin, '--brand', 'Acme', 'localhost', '--report', 'md'], { encoding: 'utf8', timeout: 10000 });
  assert.match(r.stderr, /not a public domain/);                         // domain 'localhost' was picked, not 'Acme'
});
