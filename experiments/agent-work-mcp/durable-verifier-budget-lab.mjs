// SPDX-License-Identifier: MIT
// durable-verifier-budget-lab.mjs
// Run with Node 24: node durable-verifier-budget-lab.mjs
//
// Synthetic, offline experiment. One trusted owner, one local SQLite file,
// one fixed lifetime budget shared by all cooperating worker processes.
// No network coordination, clock, replenishment, reset, or credential input.
// Generation is authenticated owner configuration by assumption. It is not
// a signature scheme and this lab manages no actual rotation key material.
//
// The cap counts committed reservations. Repeated requests may consume
// separate slots. No effect receipt or logical-request deduplication.
//
// Excludes database tampering, deletion, restoration, host compromise,
// dishonest workers, and storage that violates SQLite durability assumptions.
// All synthetic fixture directories are retained for inspection.

import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { closeSync, mkdtempSync, openSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { fileURLToPath } from 'node:url';
import { createVerifier, MAX_BUNDLE, REJECTED } from './verifier.mjs';
import { runAudit, serializeAudit } from '../portable-work-audit/relay.mjs';

const SELF = fileURLToPath(import.meta.url);
const TIMEOUT = 5000;
const CHILD_TIMEOUT = 20000;
const MAX = Number.MAX_SAFE_INTEGER;
const EXIT = Object.freeze({ race: 0, before: 72, die: 73 });
const SCHEMA = `CREATE TABLE budget (
  singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
  deployment TEXT NOT NULL CHECK (length(deployment) > 0),
  cap INTEGER NOT NULL CHECK (cap BETWEEN 1 AND ${MAX}),
  generation INTEGER NOT NULL CHECK (generation BETWEEN 1 AND ${MAX}),
  consumed INTEGER NOT NULL CHECK (consumed BETWEEN 0 AND cap)
) STRICT`;

function configuration(path, deployment, generation = 1) {
  assert.equal(typeof path, 'string');
  assert.ok(path.length > 0 && path !== ':memory:');
  assert.equal(typeof deployment, 'string');
  assert.ok(deployment.length > 0 && deployment.isWellFormed());
  assert.ok(!deployment.includes('\0'));
  assert.ok(Number.isSafeInteger(generation) && generation > 0);
  return Object.freeze({ path, deployment, generation });
}

function connect(path, readOnly = false) {
  const db = new DatabaseSync(path, { readOnly });
  try {
    db.exec(`PRAGMA busy_timeout=${TIMEOUT}; PRAGMA trusted_schema=OFF;`);
    db.exec('PRAGMA synchronous=FULL;');
    assert.equal(db.prepare('PRAGMA synchronous').get().synchronous, 2);
    return db;
  } catch (error) {
    db.close();
    throw error;
  }
}

// Exclusive creation prevents a second provisioning from replacing state.
// A failed provisioning leaves an unusable file for owner investigation.
function provision(config, cap) {
  assert.ok(Number.isSafeInteger(cap) && cap > 0);
  assert.equal(config.generation, 1);
  closeSync(openSync(config.path, 'wx', 0o600));
  const db = connect(config.path);
  try {
    db.exec('PRAGMA journal_mode=DELETE; BEGIN IMMEDIATE;');
    db.exec(SCHEMA);
    db.prepare('INSERT INTO budget VALUES (1, ?, ?, 1, 0)')
      .run(config.deployment, cap);
    db.exec('COMMIT;');
  } finally {
    db.close();
  }
}

function inspect(db, config) {
  const objects = db.prepare(
    'SELECT sql FROM sqlite_schema ORDER BY name'
  ).all();
  assert.equal(objects.length, 1, 'unexpected database schema');
  assert.equal(objects[0].sql, SCHEMA, 'schema mismatch');
  const rows = db.prepare('SELECT * FROM budget').all();
  assert.equal(rows.length, 1, 'missing or duplicate budget');
  const row = rows[0];
  assert.equal(row.singleton, 1);
  assert.equal(row.deployment, config.deployment, 'wrong deployment');
  assert.equal(row.generation, config.generation, 'stale generation');
  assert.ok(Number.isSafeInteger(row.cap) && row.cap > 0);
  assert.ok(Number.isSafeInteger(row.consumed));
  assert.ok(row.consumed >= 0 && row.consumed <= row.cap);
  return row;
}

// The read-only open cannot create a missing database. The subsequent
// writable open assumes the in-scope owner never removes or swaps files.
function existing(config) {
  const check = connect(config.path, true);
  try {
    inspect(check, config);
  } finally {
    check.close();
  }
  const db = connect(config.path);
  try {
    inspect(db, config);
    return db;
  } catch (error) {
    db.close();
    throw error;
  }
}

function state(config) {
  const db = connect(config.path, true);
  try {
    const { cap, consumed, generation } = inspect(db, config);
    return { cap, consumed, generation };
  } finally {
    db.close();
  }
}

// Owner operation only. Concurrent rotations from the same generation
// cannot both succeed. Neither cap nor consumed appears in the SET clause.
function rotate(config) {
  assert.ok(config.generation < MAX);
  const db = existing(config);
  try {
    const rows = db.prepare(`
      UPDATE budget SET generation = generation + 1
      WHERE singleton = 1 AND deployment = ? AND generation = ?
      RETURNING generation
    `).all(config.deployment, config.generation);
    assert.equal(rows.length, 1, 'rotation conflict');
    assert.equal(rows[0].generation, config.generation + 1);
    return configuration(config.path, config.deployment, rows[0].generation);
  } finally {
    db.close();
  }
}

function worker(config, verify, afterCommit = undefined) {
  assert.equal(typeof verify, 'function');
  const db = existing(config);
  const claim = db.prepare(`
    UPDATE budget SET consumed = consumed + 1
    WHERE singleton = 1 AND deployment = ? AND generation = ?
      AND consumed < cap
    RETURNING consumed
  `);

  function request(bundle) {
    if (arguments.length !== 1 || typeof bundle !== 'string' ||
        bundle.length === 0 || bundle.length > MAX_BUNDLE) return REJECTED;

    try {
      // SQLite serializes writers. The predicate and increment form one
      // atomic operation, including the generation check on every claim.
      // all() drains RETURNING to completion before verification begins.
      // No enclosing transaction exists. A commit error fails closed.
      const rows = claim.all(config.deployment, config.generation);
      if (rows.length !== 1) return REJECTED;
      if (afterCommit) afterCommit();
      // Every path below has spent one reservation. There is no refund.
      if (!bundle.isWellFormed() ||
          Buffer.byteLength(bundle, 'utf8') > MAX_BUNDLE) return REJECTED;
      return verify(bundle);
    } catch {
      return REJECTED;
    }
  }

  return Object.freeze({ request, close: () => db.close() });
}

function child(mode, path, deployment) {
  assert.ok(Object.hasOwn(EXIT, mode));
  const config = configuration(path, deployment);
  let calls = 0;
  const w = worker(config, () => {
    calls++;
    return 'ACCEPTED';
  }, mode === 'die' ? () => process.exit(EXIT.die) : undefined);

  let command = '';
  process.stdin.setEncoding('utf8');
  process.stdin.on('error', error => {
    console.error(error);
    process.exit(1);
  });
  process.stdin.on('data', chunk => {
    command += chunk;
    assert.ok('GO\n'.startsWith(command), 'invalid parent command');
  });
  process.stdin.once('end', () => {
    assert.equal(command, 'GO\n');

    // Deliberate process exit after opening the worker, before any claim.
    // This does not simulate interruption inside an open transaction.
    if (mode === 'before') process.exit(EXIT.before);

    let accepted = 0;
    for (let i = 0; i < (mode === 'race' ? 5 : 1); i++) {
      if (w.request('x') === 'ACCEPTED') accepted++;
    }
    w.close();
    assert.equal(mode, 'race', 'post-commit death hook did not run');
    assert.equal(calls, accepted);
    process.stdout.write(`${JSON.stringify({ pid: process.pid, accepted, calls })}\n`);
  });
  process.stdout.write(`READY ${process.pid}\n`);
}

function launch(mode, config) {
  const p = spawn(process.execPath,
    [SELF, '--lab-child', mode, config.path, config.deployment],
    { stdio: ['pipe', 'pipe', 'pipe'], windowsHide: true });

  let out = '', err = '', failure;
  const ready = Promise.withResolvers();
  const done = Promise.withResolvers();

  function stop() {
    if (p.pid && p.exitCode === null && p.signalCode === null) {
      p.kill('SIGKILL');
    }
  }

  function fail(error) {
    if (failure) return;
    failure = error;
    ready.reject(error);
    stop();
  }

  // One deadline covers startup, readiness, the GO barrier and completion.
  const timer = setTimeout(() => {
    fail(new Error(
      `child ${p.pid ?? 'unknown'} (${mode}) timed out after ${CHILD_TIMEOUT} ms: ${err}`
    ));
  }, CHILD_TIMEOUT);

  p.on('error', fail);
  p.stdin.on('error', fail);
  p.stdout.on('error', fail);
  p.stderr.on('error', fail);
  p.stdout.setEncoding('utf8').on('data', chunk => {
    out += chunk;
    if (out.startsWith(`READY ${p.pid}\n`)) ready.resolve();
  });
  p.stderr.setEncoding('utf8').on('data', chunk => { err += chunk; });
  p.once('close', (code, signal) => {
    clearTimeout(timer);
    ready.reject(failure ?? new Error(
      `child ${p.pid ?? 'unknown'} exited before ready (${code}, ${signal}): ${err}`
    ));
    done.resolve({ code, signal, out, err, pid: p.pid, failure });
  });

  function go() {
    if (failure) throw failure;
    if (!p.stdin.writable || p.stdin.destroyed) {
      throw new Error(`child ${p.pid} stdin unavailable`);
    }
    try {
      p.stdin.end('GO\n', error => {
        if (error) fail(error);
      });
    } catch (error) {
      fail(error);
      throw error;
    }
  }

  return { ready: ready.promise, done: done.promise, go, stop };
}

async function children(mode, config, count) {
  assert.ok(Object.hasOwn(EXIT, mode));
  const jobs = [];
  try {
    for (let i = 0; i < count; i++) jobs.push(launch(mode, config));
    await Promise.all(jobs.map(j => j.ready));
    for (const j of jobs) j.go();
    const results = await Promise.all(jobs.map(j => j.done));
    assert.equal(new Set(results.map(r => r.pid)).size, count);
    return results.map(({ code, signal, out, err, pid, failure }) => {
      if (failure) throw failure;
      assert.equal(signal, null, err);
      assert.equal(code, EXIT[mode], err);
      const lines = out.trim().split('\n');
      assert.equal(lines[0], `READY ${pid}`);
      if (mode !== 'race') {
        assert.equal(lines.length, 1);
        return { pid, code };
      }
      assert.equal(lines.length, 2);
      const result = JSON.parse(lines[1]);
      assert.equal(result.pid, pid);
      assert.ok(Number.isInteger(result.accepted) && result.accepted >= 0);
      assert.ok(result.accepted <= 5);
      assert.equal(result.calls, result.accepted);
      return result;
    });
  } finally {
    for (const j of jobs) j.stop();
    await Promise.allSettled(jobs.flatMap(j => [j.ready, j.done]));
  }
}

async function main() {
  const root = mkdtempSync(join(tmpdir(), 'durable-verifier-'));
  console.log('Retained synthetic fixture root', root);

  function fresh(name, cap) {
    const c = configuration(join(root, `${name}.sqlite`), randomUUID());
    console.log('Synthetic database', c.path);
    provision(c, cap);
    return c;
  }

  // Synthetic callback: independent processes contend for seven slots.
  const race = fresh('race', 7);
  assert.throws(() => provision(race, 7), { code: 'EEXIST' });
  const reports = await children('race', race, 4);
  assert.equal(reports.reduce((n, r) => n + r.accepted, 0), 7);
  assert.deepEqual(state(race), { cap: 7, consumed: 7, generation: 1 });
  console.log('Concurrent workers', reports, state(race));

  // Synthetic callback: an independent connection holds the writer lock
  // throughout request(). The worker must fail closed after its busy wait.
  const locked = fresh('locked', 2);
  const initial = state(locked);
  let lockCalls = 0;
  const waiting = worker(locked, () => { lockCalls++; return true; });
  try {
    const holder = connect(locked.path);
    try {
      holder.exec('BEGIN IMMEDIATE;');
      try {
        assert.equal(waiting.request('x'), REJECTED);
        assert.equal(lockCalls, 0);
      } finally {
        holder.exec('ROLLBACK;');
      }
    } finally {
      holder.close();
    }
    assert.deepEqual(state(locked), initial);
    assert.equal(lockCalls, 0);
    console.log('Held writer lock, unchanged after release', state(locked));
    assert.equal(waiting.request('x'), true);
    assert.equal(lockCalls, 1);
    assert.deepEqual(state(locked), { cap: 2, consumed: 1, generation: 1 });
  } finally {
    waiting.close();
  }

  // Deliberate pre-claim process exit. No UPDATE has been attempted.
  const before = fresh('before', 3);
  const [interrupted] = await children('before', before, 1);
  assert.deepEqual(state(before), { cap: 3, consumed: 0, generation: 1 });
  console.log('Process exit before claim', interrupted, state(before));

  // Deliberate post-commit process exit before the synthetic callback.
  const death = fresh('death', 3);
  const [dead] = await children('die', death, 1);
  assert.deepEqual(state(death), { cap: 3, consumed: 1, generation: 1 });
  console.log('Process exit after commit, before callback', dead, state(death));

  // Rotation preserves the spent slot and both remaining reservations.
  // An already-open stale worker must be blocked while quota is available.
  let calls = 0;
  const accept = () => { calls++; return true; };
  const stale = worker(death, accept);
  const next = rotate(death);
  try {
    assert.equal(stale.request('x'), REJECTED);
    assert.throws(() => worker(death, accept), /stale generation/);
    assert.throws(() => rotate(death), /stale generation/);
    assert.throws(() => worker(configuration(next.path, randomUUID(), 2), accept),
      /wrong deployment/);
    assert.equal(calls, 0);
    assert.deepEqual(state(next), { cap: 3, consumed: 1, generation: 2 });

    const current = worker(next, accept);
    try {
      assert.equal(current.request('x'), true);
      assert.equal(calls, 1);
      assert.deepEqual(state(next), { cap: 3, consumed: 2, generation: 2 });
      assert.equal(stale.request('x'), REJECTED);
      assert.equal(calls, 1);
      assert.deepEqual(state(next), { cap: 3, consumed: 2, generation: 2 });

      // Repeating the same input legitimately spends the final slot.
      assert.equal(current.request('x'), true);
      assert.equal(current.request('x'), REJECTED);
      assert.equal(calls, 2);
      assert.deepEqual(state(next), { cap: 3, consumed: 3, generation: 2 });
    } finally {
      current.close();
    }
  } finally {
    stale.close();
  }
  console.log('Rotation, stale worker blocked, remaining quota exhausted',
    calls, state(next));

  // Synthetic callback: argument guards precede claims. Encoding failures
  // and callback exceptions occur after a reservation has been committed.
  const bad = fresh('boundary', 3);
  let badCalls = 0;
  const w = worker(bad, () => { badCalls++; throw new Error('synthetic'); });
  try {
    for (const args of [[], [''], [null], [{}], ['x', next],
      ['x'.repeat(MAX_BUNDLE + 1)]]) assert.equal(w.request(...args), REJECTED);
    assert.equal(state(bad).consumed, 0);
    assert.equal(w.request('\uD800'), REJECTED);
    assert.equal(w.request('é'.repeat(MAX_BUNDLE)), REJECTED);
    assert.equal(badCalls, 0);
    assert.equal(state(bad).consumed, 2);
    assert.equal(w.request('throw'), REJECTED);
    assert.equal(w.request('blocked'), REJECTED);
    assert.equal(badCalls, 1);
  } finally {
    w.close();
  }
  assert.deepEqual(state(bad), { cap: 3, consumed: 3, generation: 1 });
  console.log('Malformed and thrown, callback calls', badCalls, state(bad));

  const missing = configuration(join(root, 'missing.sqlite'), randomUUID());
  assert.throws(() => worker(missing, accept));
  assert.throws(() => openSync(missing.path, 'r'), { code: 'ENOENT' });
  const wrong = configuration(join(root, 'wrong.sqlite'), randomUUID());
  console.log('Synthetic invalid-schema database', wrong.path);
  const other = connect(wrong.path);
  try {
    other.exec('CREATE TABLE budget (consumed INTEGER)');
  } finally {
    other.close();
  }
  assert.throws(() => worker(wrong, accept), /schema mismatch/);

  // Real verifier path: a valid synthetic audit and an altered signature
  // both reach createVerifier's callback and spend one reservation each.
  const real = fresh('real', 2);
  const fixture = await runAudit();
  const { bundle, anchor } = serializeAudit(fixture.bundle, fixture.anchor);
  const verify = createVerifier(anchor);
  const altered = JSON.parse(bundle);
  const vote = altered.episodes[0].certificate.votes[0];
  assert.ok(typeof vote.signature === 'string' && vote.signature.length > 0);
  vote.signature = (vote.signature[0] === 'A' ? 'B' : 'A') + vote.signature.slice(1);
  let verifiedCalls = 0;
  const counted = input => { verifiedCalls++; return verify(input); };
  const live = worker(real, counted);
  try {
    assert.equal(live.request(bundle).status, 'VERIFIED');
    assert.deepEqual(live.request(JSON.stringify(altered)), REJECTED);
    assert.equal(verifiedCalls, 2);
    assert.equal(live.request(bundle), REJECTED);
    assert.equal(verifiedCalls, 2);
  } finally {
    live.close();
  }

  // Real verifier path: exhausted requests must stop before the callback.
  function checkExhausted(config) {
    const reopened = worker(config, counted);
    try {
      assert.equal(reopened.request(bundle), REJECTED);
    } finally {
      reopened.close();
    }
    assert.equal(verifiedCalls, 2);
    assert.deepEqual(state(config), {
      cap: 2, consumed: 2, generation: config.generation
    });
    console.log('Real verifier calls after reopen', verifiedCalls, state(config));
  }

  // Finish reopening generation 1 before changing persistent generation.
  checkExhausted(real);
  const rotatedReal = rotate(real);
  assert.equal(rotatedReal.generation, 2);
  checkExhausted(rotatedReal);

  console.log('All assertions passed. Single-host lifetime reservations only.');
  console.log('No attacker-cost estimate, distributed guarantee, or rollback protection.');
  console.log('Owner and storage trusted. Rotation models configuration only.');
  console.log('Synthetic fixtures retained at', root);
}

const args = process.argv.slice(2);
if (args.length === 0) await main();
else if (args.length === 4 && args[0] === '--lab-child') child(...args.slice(1));
else throw new Error('Run without arguments');
