#!/usr/bin/env node
// Copyright (c) 2026 Techfunder World AG
// SPDX-License-Identifier: MIT
'use strict';
// Same as `contentum-check --mcp`: MCP server over stdio.
require('../src/mcp').serveStdio(process.stdin, process.stdout).then(() => process.exit(0));
