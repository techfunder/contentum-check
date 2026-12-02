// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Techfunder World AG
'use strict';
const test = require('node:test'); const assert = require('node:assert');
const fs = require('fs'), path = require('path');
const root = path.join(__dirname, '..');
const read = f => fs.readFileSync(path.join(root, f), 'utf8');
const pkg = JSON.parse(read('package.json'));

test('server.json matches package.json', () => {
  const s = JSON.parse(read('server.json'));
  assert.strictEqual(s.name, pkg.mcpName);
  assert.strictEqual(s.version, pkg.version);
  assert.strictEqual(s.packages[0].identifier, pkg.name);
  assert.strictEqual(s.packages[0].version, pkg.version);
  assert.ok(s.description.length <= 100);
  assert.deepStrictEqual(s.packages[0].packageArguments, [{ type: 'positional', value: '--mcp' }]);
});
test('bins exist and are executable scripts', () => {
  for (const f of Object.values(pkg.bin)) { assert.ok(fs.existsSync(path.join(root, f)), f); assert.ok(read(f).startsWith('#!/usr/bin/env node'), f); }
});
test('every shipped path in package.json files exists', () => {
  for (const f of pkg.files) assert.ok(fs.existsSync(path.join(root, f)), f);
});
test('CHANGELOG has an entry for the current version', () => { assert.ok(read('CHANGELOG.md').includes('## ' + pkg.version)); });
test('docs mention what agents need', () => {
  for (const f of ['README.md', 'docs/agents.md', 'AGENTS.md', 'llms.txt']) assert.ok(read(f).length > 200, f);
  assert.ok(read('README.md').includes('## Use from AI agents'));
  assert.ok(read('llms.txt').startsWith('# CONTENTUM Check'));
});
test('repository text carries no prices and none of the banned words', () => {
  const banned = ['ST' + 'RIX'];
  for (const f of ['README.md', 'docs/agents.md', 'AGENTS.md', 'llms.txt', 'CHANGELOG.md', 'server.json', 'smithery.yaml', 'ROADMAP.md', 'docs/owner-workflow.md', 'docs/samples/report-contentum.com.md', 'docs/samples/outreach-draft-format.txt', 'src/outreach.js', 'src/impact.js']) {
    const t = read(f);
    for (const b of banned) assert.ok(!t.includes(b), f);
    assert.ok(!/€|\bEUR\b/.test(t), f + ' mentions a price');
  }
});
test('zero runtime dependencies', () => { assert.ok(!pkg.dependencies && !pkg.devDependencies); });
