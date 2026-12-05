// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Techfunder World AG
'use strict';
const test = require('node:test');
const assert = require('node:assert');
const { daysUntil } = require('../src/check');

test('daysUntil returns null for invalid or missing dates', () => {
  assert.strictEqual(daysUntil('not-a-date', 1700000000000), null);
  assert.strictEqual(daysUntil('', 1700000000000), null);
  assert.strictEqual(daysUntil(undefined, 1700000000000), null);
});

test('daysUntil computes whole days difference relative to provided now', () => {
  const now = Date.parse('2026-01-01T00:00:00Z');
  const fiveDaysLater = new Date(now + 5 * 864e5).toISOString();
  assert.strictEqual(daysUntil(fiveDaysLater, now), 5);
});
