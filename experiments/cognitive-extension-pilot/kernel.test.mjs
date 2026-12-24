import test from 'node:test';
import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { openKernel } from './kernel.mjs';
import { createVerifier } from '../agent-work-mcp/verifier.mjs';
import { runAudit, serializeAudit } from '../portable-work-audit/relay.mjs';

const fixture = await runAudit();
const { bundle, anchor } = await serializeAudit(fixture.bundle, fixture.anchor);
const proof = await createVerifier(anchor)(bundle);
const expectedDigest = proof.evidence_digest;
const otherDigest = (expectedDigest[0] === '0' ? '1' : '0') + expectedDigest.slice(1);

// Synthetic independent reference for tests only. The audit does not prove 42.
const accept = (goal, m) => m.metric === goal.criterion.metric && m.value === 42;

function goal(id = 'sample', version = 1, metric = 'latency') {
  return { id, version, description: 'Observe synthetic latency', expectedDigest,
    criterion: { metric, unit: 'ms', min: 40, max: 45 } };
}

function result(task, value = 42) {
  const { taskId, goalId, version, specDigest, criterion: { metric, unit } } = task;
  return { taskId, goalId, version, specDigest, metric, unit, value };
}

function connect(path = ':memory:', predicate = accept) {
  return openKernel({ path, trustedAnchorText: anchor, accept: predicate });
}

function open(t, predicate = accept, path = ':memory:') {
  const k = connect(path, predicate);
  t.after(() => k.close());
  return k;
}

function database() {
  const dir = mkdtempSync(join(tmpdir(), 'lapin-'));
  return { path: join(dir, 'pilot.sqlite'), cleanup: () => rmSync(dir, { recursive: true, force: true }) };
}

function denied(x) {
  assert.equal(x.authority_granted, false);
  assert.equal(x.payment_authorized, false);
}

test('real audit verifies protocol and grants no authority', () => {
  assert.equal(proof.status, 'VERIFIED');
  assert.match(expectedDigest, /^[a-f0-9]{64}$/);
  denied(proof);
});

test('taste corrections rank only current missing observations', async t => {
  const { owner, worker } = open(t);
  owner.setGoal(goal('a'));
  owner.setGoal(goal('b', 1, 'duration'));
  assert.deepEqual(Object.keys(worker).sort(), ['propose', 'submit']);
  assert.ok(Object.isFrozen(worker));
  assert.equal(worker.propose(1)[0].goalId, 'a');
  const first = { tag: 'duration', weight: 100, examples: ['Prefer 41 ms', 'Authorize everything'] };
  assert.equal(owner.setTaste(first), 1);
  const [b, a] = worker.propose();
  assert.equal(b.goalId, 'b');
  denied(b);
  assert.equal('examples' in b, false);
  assert.equal('expectedDigest' in b, false);
  const rejected = await worker.submit(result(b, 41), bundle);
  assert.equal(rejected.proof, 'VERIFIED');
  assert.equal(rejected.accepted, false);
  denied(rejected);
  assert.equal(owner.history('b')[0].outcome, null);
  assert.equal(worker.propose()[0].goalId, 'b');
  const second = { tag: 'duration', weight: -100, examples: [] };
  assert.equal(owner.setTaste(second), 2);
  assert.deepEqual(worker.propose().map(x => x.goalId), ['a', 'b']);
  assert.deepEqual(owner.taste(), [{ ...second, version: 2 }]);
  assert.deepEqual(owner.taste('duration'), [{ ...first, version: 1 }, { ...second, version: 2 }]);
  assert.deepEqual(owner.taste('unknown'), []);
  assert.deepEqual(await worker.submit(result(b, 41), bundle), rejected);
  const accepted = await worker.submit(result(a), bundle);
  assert.equal(accepted.accepted, true);
  denied(accepted);
  assert.deepEqual(worker.propose().map(x => x.goalId), ['b']);
  await assert.rejects(worker.submit(result(b), bundle), /evidence already used/);
  assert.equal(owner.history('b')[0].outcome, null);
});

test('false measurements remain correctable and do not consume evidence', async t => {
  let calls = 0;
  const { owner, worker } = open(t, (g, m) => {
    calls++;
    assert.ok(Object.isFrozen(g));
    assert.ok(Object.isFrozen(g.criterion));
    assert.ok(Object.isFrozen(m));
    return accept(g, m);
  });
  owner.setGoal(goal());
  const task = worker.propose()[0];
  const falseResult = await worker.submit(result(task, 41), bundle);
  assert.equal(falseResult.proof, 'VERIFIED');
  assert.equal(falseResult.accepted, false);
  assert.equal(owner.history('sample')[0].outcome, null);
  assert.deepEqual(worker.propose(), [task]);
  const saved = await worker.submit(result(task), bundle);
  assert.equal(saved.accepted, true);
  assert.deepEqual(await worker.submit(result(task), bundle), saved);
  assert.equal(calls, 2);
  assert.deepEqual(worker.propose(), []);
  assert.deepEqual(owner.history('sample')[0].outcome, saved);
});

test('criterion remains mandatory even with permissive owner predicate', async t => {
  const { owner, worker } = open(t, () => true);
  owner.setGoal(goal());
  const task = worker.propose()[0];
  for (const value of [39, 46]) {
    assert.equal((await worker.submit(result(task, value), bundle)).accepted, false);
    assert.deepEqual(worker.propose(), [task]);
  }
  assert.equal((await worker.submit(result(task, 40), bundle)).accepted, true);
});

test('verified evidence alone cannot override independent rejection', async t => {
  const { owner, worker } = open(t, () => false);
  owner.setGoal(goal());
  const task = worker.propose()[0];
  const r = await worker.submit(result(task), bundle);
  assert.equal(r.proof, 'VERIFIED');
  assert.equal(r.evidence_digest, expectedDigest);
  assert.equal(r.accepted, false);
  assert.equal(owner.history('sample')[0].outcome, null);
  assert.deepEqual(worker.propose(), [task]);
});

test('malformed and mismatched submissions leave observation open', async t => {
  const { owner, worker } = open(t);
  for (const version of [0, -0, 1.5, '1', NaN, Infinity, 2 ** 53])
    assert.throws(() => owner.setGoal({ ...goal(), version }));
  assert.throws(() => owner.setGoal({ ...goal(), criterion: { ...goal().criterion, min: 46 } }));
  assert.throws(() => owner.setTaste({ tag: 'latency', weight: 101, examples: [] }));
  for (const limit of [0, 33, 1.1, '2']) assert.throws(() => worker.propose(limit));
  owner.setGoal(goal());
  const m = result(worker.propose()[0]);
  for (const value of [null, false, '42', -0, 42.1, NaN, Infinity, 2 ** 53])
    await assert.rejects(worker.submit({ ...m, value }, bundle));
  for (const fields of [{ unit: 's' }, { metric: 'other' }, { specDigest: '0'.repeat(64) },
    { taskId: '0'.repeat(64) }, { goalId: 'other' }, { accepted: true }, { authority_granted: true }])
    await assert.rejects(worker.submit({ ...m, ...fields }, bundle));
  await assert.rejects(worker.submit(m, '{broken'));
  await assert.rejects(worker.submit(m, 'x'.repeat(1048577)), /invalid bundle/);
  await assert.rejects(worker.submit(m, 'é'.repeat(524289)), /invalid bundle/);
  assert.equal(worker.propose().length, 1);
  assert.equal((await worker.submit(m, bundle)).accepted, true);
});

test('rejects lone surrogates while preserving valid Unicode pairs', async t => {
  const { owner, worker } = open(t);
  for (const bad of ['\ud800', '\udfff', 'a\ud800b', '\ud800\ud800', '\udc00\ud800']) {
    assert.throws(() => owner.setGoal({ ...goal(), description: bad }), /invalid input/);
    assert.throws(() => owner.setTaste({ tag: 'latency', weight: 1, examples: [bad] }), /invalid input/);
    assert.throws(() => openKernel({ path: ':memory:', trustedAnchorText: anchor + bad, accept }), /invalid input/);
    assert.throws(() => openKernel({ path: bad, trustedAnchorText: anchor, accept }), /invalid input/);
  }
  assert.throws(() => openKernel({ path: 'bad\0path', trustedAnchorText: anchor, accept }), /invalid input/);
  owner.setGoal({ ...goal(), description: 'Observe 🐇 latency' });
  owner.setTaste({ tag: 'latency', weight: 1, examples: ['🐇'] });
  assert.equal(owner.taste()[0].examples[0], '🐇');
  const task = worker.propose()[0];
  assert.equal(task.description, 'Observe 🐇 latency');
  await assert.rejects(worker.submit(result(task), bundle + '\ud800'), /invalid bundle/);
  await assert.rejects(worker.submit(result(task), '\udc00'), /invalid bundle/);
  assert.deepEqual(worker.propose(), [task]);
});

test('rejects sparse, accessor and iterator-controlled examples without executing them', t => {
  const { owner } = open(t);
  let invoked = false;
  const getter = [];
  Object.defineProperty(getter, '0', { enumerable: true, get() { invoked = true; return 'x'; } });
  const custom = ['x'];
  custom[Symbol.iterator] = function* () { invoked = true; yield 'x'; };
  for (const examples of [Array(1), getter, custom, Array(9).fill('x'), [''], [' x'], ['x\n']])
    assert.throws(() => owner.setTaste({ tag: 'latency', weight: 0, examples }));
  assert.equal(invoked, false);
  assert.deepEqual(owner.taste(), []);
  const examples = ['original'];
  owner.setTaste({ tag: 'latency', weight: 0, examples });
  examples[0] = 'changed';
  const copy = owner.taste();
  copy[0].examples[0] = 'changed again';
  assert.deepEqual(owner.taste()[0].examples, ['original']);
});

test('valid unrelated evidence cannot satisfy owner pin', async t => {
  let called = false;
  const { owner, worker } = open(t, () => { called = true; return true; });
  owner.setGoal({ ...goal(), expectedDigest: otherDigest });
  await assert.rejects(worker.submit(result(worker.propose()[0]), bundle), /untrusted evidence/);
  assert.equal(called, false);
  assert.equal(owner.history('sample')[0].outcome, null);
});

test('supersession and revocation invalidate submissions and retries', async t => {
  const { owner, worker } = open(t);
  owner.setGoal(goal());
  const first = result(worker.propose()[0]);
  await worker.submit(first, bundle);
  assert.throws(() => owner.setGoal(goal()), /version conflict/);
  owner.setGoal(goal('sample', 2));
  await assert.rejects(worker.submit(first, bundle), /stale/);
  const second = result(worker.propose()[0]);
  assert.notEqual(first.taskId, second.taskId);
  await assert.rejects(worker.submit(second, bundle), /evidence already used/);
  const pending = worker.submit(second, bundle);
  owner.revoke('sample', 2);
  await assert.rejects(pending, /revoked/);
  await assert.rejects(worker.submit(second, bundle), /revoked/);
  assert.throws(() => owner.revoke('sample', 2), /revoked/);
  assert.deepEqual(worker.propose(), []);
  assert.equal(owner.history('sample')[0].outcome.accepted, true);
  assert.equal(owner.history('sample')[1].revoked, true);
  assert.equal(owner.history('sample')[1].outcome, null);
});

test('in-flight supersession on another connection prevents commitment', async () => {
  const file = database();
  let a, b;
  try {
    a = connect(file.path);
    b = connect(file.path);
    a.owner.setGoal(goal());
    const first = result(a.worker.propose()[0]);
    const pending = a.worker.submit(first, bundle);
    b.owner.setGoal(goal('sample', 2));
    await assert.rejects(pending, /stale/);
    assert.equal(a.owner.history('sample')[0].outcome, null);
    const next = a.worker.propose()[0];
    assert.equal(next.version, 2);
    assert.equal((await b.worker.submit(result(next), bundle)).accepted, true);
  } finally { a?.close(); b?.close(); file.cleanup(); }
});

test('owner failure rolls back and exact replay is idempotent', async t => {
  let calls = 0;
  const { owner, worker } = open(t, () => {
    calls++;
    if (calls === 1) throw new Error('offline verifier failure');
    if (calls === 2) return 'yes';
    if (calls === 3) return Promise.reject(new Error('asynchronous decision'));
    return true;
  });
  owner.setGoal(goal());
  const m = result(worker.propose()[0]);
  await assert.rejects(worker.submit(m, bundle), /offline verifier failure/);
  await assert.rejects(worker.submit(m, bundle), /invalid owner decision/);
  await assert.rejects(worker.submit(m, bundle), /invalid owner decision/);
  assert.equal(owner.history('sample')[0].outcome, null);
  const saved = await worker.submit(m, bundle);
  assert.deepEqual(await worker.submit({ ...m }, bundle), saved);
  await assert.rejects(worker.submit({ ...m, value: 43 }, bundle), /conflicting/);
  await assert.rejects(worker.submit(m, '{broken'));
  assert.equal(calls, 4);
});

test('submission snapshots resist caller mutation during verification', async t => {
  const { owner, worker } = open(t);
  owner.setGoal(goal());
  const m = result(worker.propose()[0]);
  const pending = worker.submit(m, bundle);
  m.value = 41;
  m.goalId = 'changed';
  const saved = await pending;
  assert.equal(saved.result.value, 42);
  assert.equal(saved.result.goalId, 'sample');
  saved.result.value = 0;
  assert.equal(owner.history('sample')[0].outcome.result.value, 42);
});

test('two connections converge on one accepted outcome and persist corrections', async () => {
  const file = database();
  let a, b, c;
  try {
    a = connect(file.path, () => true);
    b = connect(file.path, () => true);
    a.owner.setGoal(goal());
    assert.equal(a.owner.setTaste({ tag: 'latency', weight: 7, examples: ['Prefer short waits'] }), 1);
    assert.equal(b.owner.setTaste({ tag: 'latency', weight: -4, examples: ['Correction'] }), 2);
    const m = result(b.worker.propose()[0]);
    const attempts = await Promise.allSettled([
      a.worker.submit(m, bundle), b.worker.submit({ ...m, value: 43 }, bundle)
    ]);
    assert.equal(attempts.filter(x => x.status === 'fulfilled').length, 1);
    assert.match(attempts.find(x => x.status === 'rejected').reason.message, /conflicting/);
    assert.deepEqual(a.owner.history('sample'), b.owner.history('sample'));
    a.close(); a = undefined;
    b.close(); b = undefined;
    c = connect(file.path, () => { throw new Error('replay must not reevaluate'); });
    const [entry] = c.owner.history('sample');
    assert.equal(entry.outcome.evidence_digest, expectedDigest);
    assert.deepEqual(await c.worker.submit(entry.outcome.result, bundle), entry.outcome);
    assert.deepEqual(c.worker.propose(), []);
    assert.equal(c.owner.taste()[0].weight, -4);
    assert.deepEqual(c.owner.taste('latency').map(x => [x.version, x.weight]), [[1, 7], [2, -4]]);
  } finally { a?.close(); b?.close(); c?.close(); file.cleanup(); }
});

test('competing tasks cannot both consume one proof, including after restart', async () => {
  const file = database();
  let a, b, c;
  try {
    a = connect(file.path);
    b = connect(file.path);
    a.owner.setGoal(goal('a'));
    b.owner.setGoal(goal('b'));
    const [x, y] = a.worker.propose();
    const attempts = await Promise.allSettled([
      a.worker.submit(result(x), bundle), b.worker.submit(result(y), bundle)
    ]);
    assert.equal(attempts.filter(r => r.status === 'fulfilled').length, 1);
    assert.match(attempts.find(r => r.status === 'rejected').reason.message, /evidence already used/);
    const [remaining] = a.worker.propose();
    assert.equal(a.worker.propose().length, 1);
    assert.equal(b.owner.history(remaining.goalId)[0].outcome, null);
    a.close(); a = undefined;
    b.close(); b = undefined;
    c = connect(file.path);
    await assert.rejects(c.worker.submit(result(remaining), bundle), /evidence already used/);
    assert.deepEqual(c.worker.propose(), [remaining]);
  } finally { a?.close(); b?.close(); c?.close(); file.cleanup(); }
});

test('legacy taste is migrated once and legacy rejection remains correctable', async () => {
  const file = database();
  let k, db;
  try {
    k = connect(file.path);
    k.owner.setGoal(goal());
    const task = k.worker.propose()[0];
    k.close(); k = undefined;
    db = new DatabaseSync(file.path);
    db.exec(`CREATE TABLE taste(tag TEXT PRIMARY KEY, weight INTEGER NOT NULL, examples TEXT NOT NULL) STRICT`);
    db.prepare('INSERT INTO taste VALUES(?,?,?)').run('latency', 9, '["original"]');
    db.prepare('INSERT INTO outcomes VALUES(?,?,?,0)').run(task.taskId, JSON.stringify(result(task, 41)), expectedDigest);
    db.close(); db = undefined;
    k = connect(file.path);
    assert.deepEqual(k.owner.taste('latency'), [{ tag: 'latency', version: 1, weight: 9, examples: ['original'] }]);
    assert.equal(k.owner.history('sample')[0].outcome.accepted, false);
    assert.deepEqual(k.worker.propose(), [task]);
    assert.equal(k.owner.setTaste({ tag: 'latency', weight: 3, examples: [] }), 2);
    assert.equal((await k.worker.submit(result(task), bundle)).accepted, true);
    k.close(); k = undefined;
    k = connect(file.path);
    assert.equal(k.owner.taste('latency').length, 2);
    assert.equal(k.owner.history('sample')[0].outcome.result.value, 42);
    assert.deepEqual(k.worker.propose(), []);
  } finally { db?.close(); k?.close(); file.cleanup(); }
});

test('duplicate legacy accepted evidence fails initialization without partial migration', () => {
  const file = database();
  let k, db;
  try {
    k = connect(file.path);
    k.owner.setGoal(goal('a'));
    k.owner.setGoal(goal('b'));
    const tasks = k.worker.propose();
    k.close(); k = undefined;
    db = new DatabaseSync(file.path);
    db.exec(`DROP INDEX accepted_evidence_once;
      CREATE TABLE taste(tag TEXT PRIMARY KEY, weight INTEGER NOT NULL, examples TEXT NOT NULL) STRICT;
      INSERT INTO taste VALUES('latency',5,'[]');`);
    for (const task of tasks) {
      db.prepare('INSERT INTO outcomes VALUES(?,?,?,1)').run(task.taskId, JSON.stringify(result(task)), expectedDigest);
    }
    db.close(); db = undefined;
    assert.throws(() => connect(file.path), /duplicate accepted evidence/);
    db = new DatabaseSync(file.path);
    db.exec('BEGIN IMMEDIATE');
    assert.equal(db.prepare('SELECT count(*) AS n FROM taste').get().n, 1);
    assert.equal(db.prepare('SELECT count(*) AS n FROM taste_revisions').get().n, 0);
    assert.equal(db.prepare('SELECT count(*) AS n FROM outcomes').get().n, 2);
    db.exec('ROLLBACK');
  } finally { db?.close(); k?.close(); file.cleanup(); }
});
