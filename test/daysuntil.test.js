// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Techfunder World AG
'use strict';
// Tests for the daysUntil helper in src/check.js. Ensures deterministic behaviour when a caller
// supplies a reference time (nowMs) and covers invalid or missing inputs.
const test = require('node:test');
const assert = require('node:assert');
const { daysUntil } = require('../src/check');

test('daysUntil returns null for missing or unparsable inputs', () => {
  assert.strictEqual(daysUntil(null), null);
  assert.strictEqual(daysUntil(''), null);
  assert.strictEqual(daysUntil('not-a-date'), null);
});

test('daysUntil rounds down fractional days and accepts a reference nowMs', () => {
  // fixed reference: 2026-01-01T00:00:00.000Z
  const nowMs = Date.UTC(2026, 0, 1, 0, 0, 0);
  // 2.9 days in the future -> floor -> 2
  const futureMs = nowMs + Math.floor(2.9 * 864e5);
  const validTo = new Date(futureMs).toISOString();
  assert.strictEqual(daysUntil(validTo, nowMs), 2);
});

test('daysUntil returns exact full days when on the boundary', () => {
  const nowMs = Date.UTC(2026, 0, 1, 0, 0, 0);
  const futureMs = nowMs + 3 * 864e5;
  const validTo = new Date(futureMs).toISOString();
  assert.strictEqual(daysUntil(validTo, nowMs), 3);
});

test('daysUntil returns negative values for past dates', () => {
  const nowMs = Date.UTC(2026, 0, 2, 0, 0, 0);
  const pastMs = nowMs - 1000; // one second in the past
  const validTo = new Date(pastMs).toISOString();
  // floor of a tiny negative fraction of a day should be -1
  assert.strictEqual(daysUntil(validTo, nowMs), -1);
});
