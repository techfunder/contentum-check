// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Techfunder World AG
'use strict';

const test = require('node:test');
const assert = require('node:assert');
const { createLimiter } = require('../src/web');

// Tests for the simple in-memory rate limiter used by the web API.
// The limiter is deterministic when given a custom `now` function, so
// we drive time manually to assert behaviour without waiting.

test('createLimiter enforces per-key maximum within the window and resets after window', () => {
  // Simulated time in ms
  let t = 0;
  const now = () => t;
  const limiter = createLimiter(2, 1000, now); // allow 2 events per 1000ms
  const key = '1.2.3.4';

  // first two attempts succeed
  let r = limiter.take(key);
  assert.strictEqual(r.ok, true, 'first take should be allowed');
  r = limiter.take(key);
  assert.strictEqual(r.ok, true, 'second take should be allowed');

  // a third immediate attempt is rejected
  r = limiter.take(key);
  assert.strictEqual(r.ok, false, 'third take should be blocked');
  assert.ok(typeof r.retryAfter === 'number' && r.retryAfter >= 1, 'retryAfter should be a positive number');

  // advance time past the first hit's window -> should allow again
  t += 1000; // now = 1000
  r = limiter.take(key);
  assert.strictEqual(r.ok, true, 'after window passes, take should be allowed');
});

test('createLimiter treats keys independently', () => {
  let t = 0;
  const now = () => t;
  const limiter = createLimiter(1, 500, now);
  const a = 'ip-a', b = 'ip-b';

  // consume quota for 'a'
  assert.strictEqual(limiter.take(a).ok, true);
  assert.strictEqual(limiter.take(a).ok, false, 'second take for a should be blocked');

  // 'b' is independent and still allowed
  assert.strictEqual(limiter.take(b).ok, true, 'first take for b should be allowed');

  // advance past window for 'a', then 'a' is allowed again
  t += 600;
  assert.strictEqual(limiter.take(a).ok, true, 'after window a should be allowed again');
});
