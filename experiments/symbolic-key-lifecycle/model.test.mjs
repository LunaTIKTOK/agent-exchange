import test from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes, createCipheriv, createDecipheriv } from 'node:crypto';
import {
  summarize,
  countHistories,
  staticClosedForm,
  freshnessExamples
} from './model.mjs';

const POLICIES = ['static', 'simultaneous', 'staggered'];

const EXPECTED = {
  static: { total: 729, everBoth: 602, neverBoth: 127 },
  simultaneous: { total: 729, everBoth: 0, neverBoth: 729 },
  staggered: { total: 729, everBoth: 281, neverBoth: 448 }
};

test('exhaustive six-epoch counts and exact policy set', () => {
  const result = summarize();
  assert.deepEqual(Object.keys(result), POLICIES);
  assert.deepEqual(result, EXPECTED);
});

test('BigInt dynamic programming agrees with exhaustive enumeration', () => {
  const exhaustive = summarize();
  for (const policy of POLICIES) {
    const row = exhaustive[policy];
    assert.deepEqual(countHistories(policy, 6), {
      total: BigInt(row.total),
      everBoth: BigInt(row.everBoth),
      neverBoth: BigInt(row.neverBoth)
    }, policy);
  }
});

test('one epoch cannot contain both labeled events', () => {
  for (const policy of POLICIES) {
    assert.deepEqual(countHistories(policy, 1), {
      total: 3n, everBoth: 0n, neverBoth: 3n
    });
  }
});

test('early boundaries distinguish all three policies', () => {
  assert.deepEqual(countHistories('static', 2), {
    total: 9n, everBoth: 2n, neverBoth: 7n
  });
  assert.deepEqual(countHistories('simultaneous', 2), {
    total: 9n, everBoth: 0n, neverBoth: 9n
  });
  assert.deepEqual(countHistories('staggered', 2), {
    total: 9n, everBoth: 1n, neverBoth: 8n
  });
  assert.deepEqual(countHistories('staggered', 3), {
    total: 27n, everBoth: 5n, neverBoth: 22n
  });
});

test('static inclusion-exclusion agrees with DP throughout the bound', () => {
  for (let n = 1; n <= 128; n++) {
    assert.deepEqual(countHistories('static', n), staticClosedForm(n), `n=${n}`);
  }
});

test('exact totals, partitions and policy ordering for all bounded lengths', () => {
  for (let n = 1; n <= 128; n++) {
    const total = 3n ** BigInt(n);
    const rows = POLICIES.map(policy => countHistories(policy, n));
    for (const row of rows) {
      assert.equal(typeof row.total, 'bigint');
      assert.equal(typeof row.everBoth, 'bigint');
      assert.equal(typeof row.neverBoth, 'bigint');
      assert.equal(row.total, total);
      assert.equal(row.everBoth + row.neverBoth, total);
      assert.ok(row.everBoth >= 0n && row.neverBoth >= 0n);
    }
    const [fixed, simultaneous, staggered] = rows;
    assert.equal(simultaneous.everBoth, 0n);
    assert.equal(simultaneous.neverBoth, total);
    assert.ok(staggered.everBoth <= fixed.everBoth);
    if (n >= 2) {
      assert.ok(staggered.everBoth > 0n);
      assert.ok(staggered.everBoth < fixed.everBoth);
    }
  }
});

test('historical success persists through every possible extension', () => {
  for (const policy of POLICIES) {
    let previous = countHistories(policy, 1);
    for (let n = 2; n <= 128; n++) {
      const current = countHistories(policy, n);
      assert.ok(current.everBoth >= 3n * previous.everBoth);
      previous = current;
    }
  }
});

test('128 epochs retain exact counts beyond Number precision', () => {
  const limit = BigInt(Number.MAX_SAFE_INTEGER);
  const total = 3n ** 128n;
  assert.ok(total > limit);
  const fixed = countHistories('static', 128);
  assert.equal(fixed.total, total);
  assert.equal(fixed.neverBoth, (1n << 129n) - 1n);
  assert.equal(fixed.everBoth, total - fixed.neverBoth);
  const staggered = countHistories('staggered', 128);
  assert.ok(staggered.everBoth > limit);
  assert.ok(staggered.neverBoth > limit);
  assert.equal(staggered.everBoth + staggered.neverBoth, total);
});

test('policy validation accepts only exact primitive policy names', () => {
  for (const policy of POLICIES) {
    assert.doesNotThrow(() => countHistories(policy, 1));
  }
  const invalid = [
    undefined, null, false, true, 0, 1n, NaN, Symbol('static'),
    '', 'Static', 'STATIC', ' static', 'static ', 'static\n', 'static\0',
    'simultaneous ', 'Staggered', 'stagger', 'unknown',
    '__proto__', 'constructor', 'toString', 'hasOwnProperty',
    ['static'], new String('static'), {}, Object.create(null),
    { toString() { throw new Error('unexpected coercion'); } }
  ];
  for (const policy of invalid) {
    assert.throws(() => countHistories(policy, 1), TypeError);
    assert.throws(() => countHistories(policy, 6), TypeError);
  }
});

test('epoch validation rejects coercion and out-of-range values', () => {
  const invalid = [
    undefined, null, false, true, 0, -0, -1, 1.5, 127.5, 129,
    NaN, Infinity, -Infinity, Number.MAX_SAFE_INTEGER + 1,
    '6', 6n, [6], new Number(6), {}, Symbol('6'),
    { valueOf() { throw new Error('unexpected coercion'); } }
  ];
  for (const n of invalid) {
    assert.throws(() => staticClosedForm(n), RangeError);
    for (const policy of POLICIES) {
      assert.throws(() => countHistories(policy, n), RangeError);
    }
  }
});

test('returned aggregates do not mutate subsequent computations', () => {
  const first = summarize();
  first.static.everBoth = -1;
  delete first.staggered;
  assert.deepEqual(summarize(), EXPECTED);
  const row = countHistories('static', 6);
  row.total = 0n;
  assert.deepEqual(countHistories('static', 6), staticClosedForm(6));
});

test('freshness requires both assumed independent replacements', () => {
  assert.deepEqual(freshnessExamples(), {
    unchanged: false,
    contextOnly: false,
    onlyA: false,
    onlyB: false,
    bothIndependent: true
  });
});

test('ordinary local AES-256-GCM authenticated roundtrip', () => {
  const key = randomBytes(32);
  try {
    const iv = randomBytes(12);
    const message = Buffer.from('fixed synthetic message', 'utf8');
    const cipher = createCipheriv('aes-256-gcm', key, iv);
    const ciphertext = Buffer.concat([cipher.update(message), cipher.final()]);
    const tag = cipher.getAuthTag();

    const decipher = createDecipheriv('aes-256-gcm', key, iv);
    decipher.setAuthTag(tag);
    const plaintext = Buffer.concat([
      decipher.update(ciphertext), decipher.final()
    ]);
    assert.deepEqual(plaintext, message);
  } finally {
    key.fill(0);
  }
});
