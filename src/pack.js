// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Techfunder World AG
'use strict';
// One command for the whole loop up to the human step: check -> owner report -> owner contacts -> outreach draft.
//   build(domain, opts, deps?) -> { report, contacts, outreach, files: { 'name': 'content' } }
//   write(dir, files)          -> list of written paths; creates the directory, REFUSES to overwrite an existing file
// Nothing here sends anything. deps (for tests): { run, discover }.

const fs = require('fs'), path = require('path');
const { report: toReport } = require('./findings');
const { ownerReport } = require('./ownerreport');
const { outreach } = require('./outreach');

async function build(domain, opts, deps) {
  const o = opts || {}, d = deps || {};
  const run = d.run || require('./check').run;
  const discover = d.discover || require('./contacts').discover;
  const raw = await run(domain);
  const report = toReport(raw);
  const contacts = report.status === 'complete' ? await discover(domain, d.discoverDeps).catch(() => null) : null;
  const draft = outreach(report, contacts, o);
  const files = {
    'result.json': JSON.stringify(report, null, 2) + '\n',
    'report.md': ownerReport(report, Object.assign({}, o, { format: 'md' })) + '\n',
    'report.html': ownerReport(report, Object.assign({}, o, { format: 'html' })) + '\n'
  };
  if (contacts) files['contacts.json'] = JSON.stringify(contacts, null, 2) + '\n';
  if (draft.status === 'draft') files['outreach-draft.txt'] = draft.text + '\nNotes for the sender (delete before sending):\n' + draft.warnings.map(w => '- ' + w).join('\n') + '\n';
  return { report, contacts, outreach: draft, files };
}

function write(dir, files) {
  const names = Object.keys(files);
  for (const n of names) if (fs.existsSync(path.join(dir, n))) throw new Error(`refusing to overwrite ${path.join(dir, n)}; pick a new directory`);
  fs.mkdirSync(dir, { recursive: true });
  return names.map(n => { const p = path.join(dir, n); fs.writeFileSync(p, files[n], { flag: 'wx' }); return p; });
}

module.exports = { build, write };
