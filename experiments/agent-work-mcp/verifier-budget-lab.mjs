// SPDX-License-Identifier: MIT
// verifier-budget-lab.mjs
// Node.js 24 ESM. Synthetic offline experiment.
// Run with node experiments/agent-work-mcp/verifier-budget-lab.mjs
//
// One trusted owner retains one budget per deployment epoch. Expose only
// verify at the request boundary. Windows are fixed, half-open intervals
// anchored at construction. Reservations count synchronous invocations.
//
// No authorization, replay protection, persistence or distributed accounting.
// No absolute bound on CPU, input processing, preflight work or instance creation.
// No network traffic, TLS handshake, cryptographic strength or attack cost
// is measured.

import assert from 'node:assert/strict';
import { Buffer } from 'node:buffer';
import process from 'node:process';

import { createVerifier, MAX_BUNDLE, REJECTED } from './verifier.mjs';
import { runAudit, serializeAudit } from '../portable-work-audit/relay.mjs';
import { createOwner, resolve, extendWorlds, GROUPS } from './adaptive-crypto.mjs';

const TRIALS = 12;
const MAX_CALLS = 100;
const MAX_NS = (1n << 64n) - 1n;
const SECOND_NS = 1_000_000_000n;

const validTime = t => typeof t === 'bigint' && t >= 0n && t <= MAX_NS;

/**
 * Trusted configuration supplies the epoch, synchronous verifier and
 * monotonic uint64 nanosecond clock. Replacing the instance starts a new
 * budget. Retaining the instance is the owner's responsibility.
 *
 * Clock rollback fails closed until the high-water mark is reached.
 * State contains fixed configuration and bounded counters. No proof,
 * caller identity, verification result or replay history is retained.
 */
export function createVerifierBudget({ epoch, cap, windowNs, clock, verifier }) {
  if (typeof epoch !== 'string' || epoch.length < 1 ||
      epoch.length > 64 || /[^A-Za-z0-9_-]/.test(epoch)) {
    throw new TypeError('Invalid epoch');
  }
  if (!Number.isSafeInteger(cap) || cap < 1) {
    throw new RangeError('Invalid invocation cap');
  }
  if (!validTime(windowNs) || windowNs === 0n) {
    throw new RangeError('Invalid window duration');
  }
  if (typeof clock !== 'function' || typeof verifier !== 'function') {
    throw new TypeError('Trusted clock and synchronous verifier required');
  }

  const origin = clock();
  if (!validTime(origin)) throw new RangeError('Invalid initial clock');

  let highWater = origin;
  let windowIndex = 0n;
  let reserved = 0;
  let readingClock = false;

  function verify(text) {
    // Constant-time shape checks precede clock access and string scans.
    if (arguments.length !== 1 || readingClock ||
        typeof text !== 'string' || !text.length ||
        text.length > MAX_BUNDLE) return REJECTED;

    let now;
    readingClock = true;
    try {
      now = clock();
    } catch {
      return REJECTED;
    } finally {
      readingClock = false;
    }

    if (!validTime(now) || now < highWater) return REJECTED;
    highWater = now;

    const index = (now - origin) / windowNs;
    if (index > windowIndex) {
      windowIndex = index;
      reserved = 0;
    }

    // Exhaustion avoids both full-string scans.
    if (reserved >= cap) return REJECTED;
    if (!text.isWellFormed() ||
        Buffer.byteLength(text, 'utf8') > MAX_BUNDLE) return REJECTED;

    // Reserve before entering trusted code, including reentrant calls.
    reserved++;
    try {
      return verifier(text);
    } catch {
      return REJECTED;
    }
  }

  // Owner-only diagnostics never advance the clock or reset the budget.
  const inspect = () => Object.freeze({
    epoch, cap, windowNs, windowIndex, reserved, remaining: cap - reserved
  });

  return Object.freeze({ verify, inspect });
}

function testBudget() {
  let now = 1000n;
  let calls = 0;
  let reads = 0;
  const options = {
    epoch: 'test', cap: 2, windowNs: 100n,
    clock: () => { reads++; return now; },
    verifier: () => ++calls
  };
  const make = overrides => createVerifierBudget({ ...options, ...overrides });

  for (const epoch of ['', 'bad epoch', 'bad\n', 'x'.repeat(65), null]) {
    assert.throws(() => make({ epoch }), TypeError);
  }
  for (const cap of [0, -1, 1.5, NaN, Infinity, 2 ** 53]) {
    assert.throws(() => make({ cap }), RangeError);
  }
  for (const windowNs of [0n, -1n, MAX_NS + 1n, 1]) {
    assert.throws(() => make({ windowNs }), RangeError);
  }
  for (const t of [-1n, MAX_NS + 1n, 0, null]) {
    assert.throws(() => make({ clock: () => t }), RangeError);
  }
  assert.throws(() => make({ clock: null }), TypeError);
  assert.throws(() => make({ verifier: null }), TypeError);

  const { verify, inspect } = make();
  const initialReads = reads;
  for (const value of ['', null, {}, 1, 'a'.repeat(MAX_BUNDLE + 1)]) {
    assert.equal(verify(value), REJECTED);
  }
  assert.equal(verify(), REJECTED);
  assert.equal(verify('x', 'principal'), REJECTED);
  assert.equal(verify('x', 2000n), REJECTED);
  assert.equal(reads, initialReads);

  const exact = 'é'.repeat(Math.floor(MAX_BUNDLE / 2)) +
    'a'.repeat(MAX_BUNDLE % 2);
  const oversized = 'é'.repeat(Math.floor(MAX_BUNDLE / 2) + 1);
  assert.equal(Buffer.byteLength(exact), MAX_BUNDLE);
  assert.ok(oversized.length <= MAX_BUNDLE);
  assert.ok(Buffer.byteLength(oversized) > MAX_BUNDLE);
  assert.equal(verify(oversized), REJECTED);
  assert.equal(verify('\ud800'), REJECTED);
  assert.equal(verify('\udc00'), REJECTED);
  assert.equal(inspect().reserved, 0);

  assert.equal(verify(exact), 1);
  now = 1099n;
  assert.equal(verify('x'), 2);
  assert.equal(verify('x'), REJECTED);
  assert.equal(verify(oversized), REJECTED);
  assert.equal(inspect().remaining, 0);
  assert.equal(calls, 2);

  now = 1100n;
  assert.equal(verify('x'), 3);
  assert.equal(inspect().windowIndex, 1n);
  now = 1099n;
  assert.equal(verify('x'), REJECTED);
  assert.equal(inspect().remaining, 1);
  now = 1100n;
  assert.equal(verify('x'), 4);
  now = 1450n;
  assert.equal(verify('x'), 5);
  assert.equal(inspect().windowIndex, 4n);
  assert.equal(inspect().reserved, 1);

  for (const t of [-1n, MAX_NS + 1n, 1, undefined]) {
    now = t;
    assert.equal(verify('x'), REJECTED);
  }
  assert.equal(calls, 5);
  now = 1450n;

  let fault = false;
  const broken = make({ clock() {
    if (fault) throw new Error('clock failure');
    return now;
  } });
  fault = true;
  assert.equal(broken.verify('x'), REJECTED);
  assert.equal(broken.inspect().reserved, 0);

  let attempts = 0;
  const errors = make({ verifier() {
    if (++attempts === 1) throw new Error('verifier failure');
    return REJECTED;
  } });
  for (let i = 0; i < 3; i++) assert.equal(errors.verify('x'), REJECTED);
  assert.equal(attempts, 2);
  assert.equal(errors.inspect().remaining, 0);

  let nested;
  const recursive = make({ cap: 1, verifier() {
    nested = recursive.verify('nested');
    return 'outer';
  } });
  assert.equal(recursive.verify('x'), 'outer');
  assert.equal(nested, REJECTED);
  assert.equal(recursive.inspect().reserved, 1);

  let duringRead;
  const guarded = make({ clock() {
    if (duringRead) nested = duringRead('nested');
    return now;
  } });
  duringRead = guarded.verify;
  nested = undefined;
  assert.equal(guarded.verify('x'), 6);
  assert.equal(nested, REJECTED);
}

function measure(count, operation, check) {
  const wall = [];
  const cpu = [];
  for (let i = 0; i < count; i++) {
    const before = process.cpuUsage();
    const start = process.hrtime.bigint();
    const result = operation();
    const elapsed = process.hrtime.bigint() - start;
    const usage = process.cpuUsage(before);
    wall.push(Number(elapsed) / 1000);
    cpu.push(usage.user + usage.system);
    check(result);
  }
  function percentiles(values) {
    values.sort((a, b) => a - b);
    const at = p => values[Math.ceil(p * count) - 1];
    return { p50: at(0.50), p95: at(0.95) };
  }
  return { samples: count, wallUs: percentiles(wall), cpuUs: percentiles(cpu) };
}

function measurePolicy() {
  const owner = createOwner('x', [[]]);
  const select = () => resolve(owner, GROUPS, GROUPS);
  const expectGroup = group => result => assert.equal(result.group, group);

  const classical = measure(TRIALS, select, expectGroup('X25519'));
  const extension = measure(1,
    () => extendWorlds(owner, 1, [[], ['X25519']]),
    () => {});
  const hybrid = measure(TRIALS, select, expectGroup('X25519MLKEM768'));

  return { classical, extension, hybrid };
}

async function main() {
  testBudget();

  const fixture = await runAudit();
  const { bundle: bundleText, anchor: anchorText } =
    serializeAudit(fixture.bundle, fixture.anchor);

  const changed = JSON.parse(bundleText);
  const vote = changed.episodes[0].certificate.votes[0];
  assert.match(vote.signature, /^[0-9a-f]+$/i);
  vote.signature = (vote.signature[0] === '0' ? '1' : '0') +
    vote.signature.slice(1);
  const tampered = JSON.stringify(changed);

  let actualCalls = 0;
  const real = createVerifier(anchorText);
  function direct(text) {
    assert.ok(actualCalls < MAX_CALLS);
    actualCalls++;
    return real(text);
  }

  const expected = direct(bundleText);
  assert.equal(expected.status, 'VERIFIED');
  assert.deepEqual(direct(tampered), REJECTED);

  // Frozen synthetic time makes exhaustion independent of machine speed.
  const budget = createVerifierBudget({
    epoch: 'offline', cap: 2 * TRIALS, windowNs: SECOND_NS,
    clock: () => 0n, verifier: direct
  });
  const valid = result => assert.deepEqual(result, expected);
  const rejected = result => assert.deepEqual(result, REJECTED);
  const sample = (fn, text, check) => measure(TRIALS, () => fn(text), check);

  const paths = {
    directValid: sample(direct, bundleText, valid),
    budgetedValid: sample(budget.verify, bundleText, valid),
    directTampered: sample(direct, tampered, rejected),
    budgetedTampered: sample(budget.verify, tampered, rejected)
  };

  assert.equal(budget.inspect().remaining, 0);
  const before = actualCalls;
  paths.empty = sample(budget.verify, '', rejected);
  paths.exhausted = sample(budget.verify, bundleText, rejected);
  assert.equal(actualCalls, before);
  assert.equal(actualCalls, 2 + 4 * TRIALS);
  assert.ok(actualCalls <= MAX_CALLS);

  const compartments = 3;
  const hypotheticalUnits = 10;
  const summary = {
    experiment: 'synthetic-offline',
    tests: 'passed',
    trialsPerPath: TRIALS,
    realVerifierCalls: actualCalls,
    maximumRealVerifierCalls: MAX_CALLS,
    budget: { cap: budget.inspect().cap, windowNs: String(SECOND_NS) },
    timing: 'process CPU and monotonic wall microseconds, nearest-rank',
    paths,
    policyOnly: measurePolicy(),
    conditionalArithmetic: {
      compartments,
      hypotheticalUnits,
      independentIfAllRequired: compartments * hypotheticalUnits,
      commonModeIfOneSuffices: hypotheticalUnits,
      interpretation: 'Illustrative arithmetic only. No actual attacker cost.'
    },
    scope: [
      'Aggregate synchronous invocation cap within one process and epoch',
      'No authorization, persistence, replay or distributed guarantees',
      'No absolute byte-processing or CPU cost guarantee',
      'No network, TLS handshake or cryptographic strength measurement'
    ]
  };
  process.stdout.write(JSON.stringify(summary, null, 2) + '\n');
}

if (import.meta.main) await main();
