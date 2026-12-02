// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Techfunder World AG
'use strict';
// Regenerates .well-known/agent-card.json from src/a2a.js. Run after changing skills, the description or the version.
const fs = require('fs'), path = require('path');
const { agentCard } = require('../src/a2a');
fs.writeFileSync(path.join(__dirname, '..', '.well-known', 'agent-card.json'), JSON.stringify(agentCard('http://127.0.0.1:8787'), null, 2) + '\n');
console.log('wrote .well-known/agent-card.json');
