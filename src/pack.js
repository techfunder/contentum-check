// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Techfunder World AG
'use strict';
// One command: check -> owner report, written to a folder. (Owner contact discovery and outreach drafts are a Contentum partner service.)
//   build(domain, opts, deps?) -> { report, files: { 'name': 'content' } }
//   write(dir, files)          -> list of written paths; creates the directory, REFUSES to overwrite an existing file
// Nothing here sends anything. deps (for tests): { run }.

const fs = require('fs'), path = require('path');
const { report: toReport } = require('./findings');
const { ownerReport } = require('./ownerreport');

async function build(domain, opts, deps) {
  const o = opts || {}, d = deps || {};
  const run = d.run || require('./check').run;
  const raw = await run(domain);
  const report = toReport(raw);
  const files = {
    'result.json': JSON.stringify(report, null, 2) + '\n',
    'report.md': ownerReport(report, Object.assign({}, o, { format: 'md' })) + '\n',
    'report.html': ownerReport(report, Object.assign({}, o, { format: 'html' })) + '\n'
  };
  return { report, files };
}

function write(dir, files) {
  const names = Object.keys(files);
  for (const n of names) if (fs.existsSync(path.join(dir, n))) throw new Error(`refusing to overwrite ${path.join(dir, n)}; pick a new directory`);
  fs.mkdirSync(dir, { recursive: true });
  return names.map(n => { const p = path.join(dir, n); fs.writeFileSync(p, files[n], { flag: 'wx' }); return p; });
}

module.exports = { build, write };
