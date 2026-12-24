// SPDX-License-Identifier: MIT
import test from 'node:test';
import assert from 'node:assert/strict';
import { openTasteLearning } from './taste-learning.mjs';

const manualWeights = { quality: 1, speed: 3, clarity: 2 };
const open = (path = ':memory:') => openTasteLearning({ path, manualWeights });
const label = (owner, id, left = 'quality', right = 'speed', choice = 'left', supersedes) =>
  owner.compare({ id, left, right, label: choice, ...(supersedes === undefined ? {} : { supersedes }) });

function proposal(metric, index) {
  return Object.freeze({
    taskId: `task-${index}`, goalId: `goal-${index}`, version: 1,
    specDigest: `digest-${index}`, description: `Synthetic goal ${index}`,
    criterion: Object.freeze({ metric, unit: 'points', min: 0, max: 100 }),
    authority_granted: false, payment_authorized: false
  });
}

function train(owner) {
  for (let i = 0; i < 6; i++) label(owner, `train-${i}`);
}

test('append-only history, exact revisions, independent repeat comparisons and replay rejection', t => {
  const pilot = open();
  t.after(() => pilot.close());
  const o = pilot.owner;
  const first = label(o, 'a');
  const second = label(o, 'b');
  const revised = label(o, 'c', 'speed', 'quality', 'left', 'a');
  assert.equal(first.seq, 1);
  assert.equal(second.seq, 2);
  assert.equal(revised.seq, 3);
  assert.equal(revised.root, 'a');
  assert.equal(revised.sign, -1);
  assert.equal(o.inspect('quality').evidence, 2);
  assert.equal(o.inspect('quality').score, 0);
  assert.throws(() => label(o, 'a'), /Duplicate/);
  assert.throws(() => label(o, 'd', 'quality', 'speed', 'left', 'a'), /current/);
  assert.throws(() => label(o, 'd', 'quality', 'clarity', 'left', 'c'), /pair/);
  assert.throws(() => label(o, 'd', 'quality', 'speed', 'left', 'missing'), /Unknown/);
  const final = label(o, 'd', 'quality', 'speed', 'tie', 'c');
  assert.equal(final.seq, 4);
  assert.equal(final.root, 'a');
  assert.equal(final.sign, 0);
  assert.deepEqual(o.history(), [first, second, revised, final]);
  const copy = o.history();
  copy[0].sign = -1;
  assert.equal(o.history()[0].sign, 1);
});

test('malformed inputs cannot append observations', t => {
  const pilot = open();
  t.after(() => pilot.close());
  const o = pilot.owner;
  const valid = { id: 'ok', left: 'quality', right: 'speed', label: 'left' };
  for (const change of [
    { id: '' }, { id: 'x'.repeat(97) }, { id: 1 }, { left: 'bad tag' },
    { right: 'quality' }, { left: 'x'.repeat(65) }, { right: null },
    { label: 'win' }, { label: 1 }, { supersedes: null }, { seq: 99 },
    { authority_granted: true }, { left: 'a|b' }
  ]) assert.throws(() => o.compare({ ...valid, ...change }));
  assert.throws(() => o.compare(null));
  assert.throws(() => o.evaluateSynthetic(-1));
  assert.throws(() => o.evaluateSynthetic(1));
  assert.throws(() => o.inspect('bad tag'));
  assert.deepEqual(o.history(), []);
  for (const bad of [{}, { x: Infinity }, { x: '1' }, { 'bad tag': 1 }, { x: 1001 }]) {
    assert.throws(() => openTasteLearning({ path: ':memory:', manualWeights: bad }));
  }
  assert.throws(() => openTasteLearning({ path: ':memory:' }), /required/);
  assert.throws(() => open('file:example.db'));
});

test('unknown and low-evidence tags stay in manual order, stable ties and unchanged capabilities', async t => {
  const pilot = open();
  t.after(() => pilot.close());
  const o = pilot.owner;
  train(o);
  label(o, 'rare', 'clarity', 'other');
  assert.equal(o.inspect('missing').status, 'unknown');
  assert.equal(o.inspect('clarity').status, 'low-evidence');
  assert.equal(o.inspect('quality').status, 'familiar');
  assert.ok(o.inspect('quality').score < 1);
  const list = Object.freeze(['speed', 'quality', 'quality', 'missing', 'speed', 'clarity', 'speed', 'quality'].map(proposal));
  const calls = [];
  const receipt = Object.freeze({ accepted: false });
  const underlying = {
    propose(n) { assert.equal(this, underlying); calls.push(n); return list; },
    submit(...args) { assert.equal(this, underlying); calls.push(args); return receipt; },
    owner: o
  };
  const worker = pilot.wrapWorker(underlying);
  assert.deepEqual(Object.keys(worker).sort(), ['propose', 'submit']);
  assert.ok(Object.isFrozen(worker));
  const ranked = worker.propose();
  const expected = [1, 2, 0, 3, 4, 5, 7, 6];
  expected.forEach((index, i) => assert.equal(ranked[i], list[index]));
  assert.equal(new Set(ranked).size, list.length);
  for (const p of ranked) {
    assert.equal(p.authority_granted, false);
    assert.equal(p.payment_authorized, false);
  }
  assert.deepEqual(worker.propose(2), ranked.slice(0, 2));
  assert.deepEqual(worker.propose(0), []);
  for (const n of [-1, 33, 1.5, '8', NaN]) assert.throws(() => worker.propose(n));
  const payload = { proof: 'unchanged' };
  assert.equal(worker.submit(payload, 7), receipt);
  assert.deepEqual(calls, [32, 32, 32, [payload, 7]]);
  assert.equal(calls.at(-1)[0], payload);
  const asyncWorker = pilot.wrapWorker({ async propose() { return list; }, submit() {} });
  assert.deepEqual(await asyncWorker.propose(32), ranked);
});

test('equal learned scores retain manual order, including explicit owner ties', t => {
  const pilot = open();
  t.after(() => pilot.close());
  for (let i = 0; i < 3; i++) label(pilot.owner, `tie-${i}`, 'speed', 'quality', 'tie');
  const list = ['speed', 'quality', 'speed'].map(proposal);
  const worker = pilot.wrapWorker({ propose: () => list, submit() {} });
  assert.deepEqual(worker.propose(), list);
  assert.equal(pilot.owner.inspect('speed').score, 0);
  assert.equal(pilot.owner.evaluateSynthetic(0).learned.coverage, 0);
  assert.equal(pilot.owner.evaluateSynthetic(0).learned.accuracy, 0);
});

test('synthetic chronological evaluation improves on precommitted manual weights', t => {
  const pilot = open();
  t.after(() => pilot.close());
  const o = pilot.owner;
  train(o);
  const cutoff = o.history().at(-1).seq;
  for (let i = 0; i < 10; i++) {
    if (i % 2) label(o, `test-${i}`, 'speed', 'quality', 'right');
    else label(o, `test-${i}`);
  }
  label(o, 'unknown-test', 'quality', 'novel');
  label(o, 'tie-test', 'quality', 'speed', 'tie');
  const report = o.evaluateSynthetic(cutoff);
  assert.equal(report.syntheticOnly, true);
  assert.equal(report.trainingComparisons, 6);
  assert.equal(report.learned.total, 12);
  assert.equal(report.learned.correct, 10);
  assert.equal(report.learned.coverage, 11 / 12);
  assert.equal(report.learned.accuracy, 10 / 12);
  assert.equal(report.manual.accuracy, 0);
  assert.equal(report.manual.coverage, 11 / 12);
  assert.ok(report.learned.accuracy > report.manual.accuracy);
  assert.equal(o.evaluateSynthetic(o.history().length).learned.accuracy, null);
});

test('later corrections cannot rewrite either training or held-out targets', t => {
  const pilot = open();
  t.after(() => pilot.close());
  const o = pilot.owner;
  train(o);
  label(o, 'test');
  const before = o.evaluateSynthetic(6);
  for (let i = 0; i < 6; i++) label(o, `fix-${i}`, 'quality', 'speed', 'right', `train-${i}`);
  label(o, 'fix-test', 'quality', 'speed', 'right', 'test');
  assert.ok(o.inspect('quality').score < 0);
  const after = o.evaluateSynthetic(6);
  assert.deepEqual(after.learned, before.learned);
  assert.deepEqual(after.manual, before.manual);
  assert.equal(after.excludedLaterRevisions, 7);
  assert.equal(after.trainingComparisons, 6);
  assert.equal(after.learned.correct, 1);
  label(o, 'future', 'quality', 'speed', 'right');
  assert.equal(o.evaluateSynthetic(14).learned.correct, 1);
});

test('held-out labels do not update the frozen model', t => {
  const pilot = open();
  t.after(() => pilot.close());
  const o = pilot.owner;
  label(o, 'one');
  label(o, 'two');
  for (let i = 0; i < 12; i++) label(o, `future-${i}`);
  assert.equal(o.inspect('quality').status, 'familiar');
  assert.equal(o.evaluateSynthetic(2).learned.covered, 0);
  assert.equal(o.evaluateSynthetic(2).learned.correct, 0);
});

test('separate stores and bounded shortlist', t => {
  const a = open(), b = open();
  t.after(() => { a.close(); b.close(); });
  train(a.owner);
  assert.deepEqual(b.owner.history(), []);
  const list = Array.from({ length: 32 }, (_, i) => proposal(i % 2 ? 'quality' : 'speed', i));
  const raw = { propose(n) { assert.equal(n, 32); return list; }, submit() {} };
  const ranked = a.wrapWorker(raw).propose(32);
  assert.equal(ranked.length, 32);
  assert.deepEqual(new Set(ranked), new Set(list));
  assert.deepEqual(b.wrapWorker(raw).propose(32), list);
  assert.equal(a.wrapWorker(raw).propose().length, 8);
  assert.throws(() => a.wrapWorker({ ...raw, propose: () => [...list, list[0]] }).propose(), /shortlist/);
});

// Explicit opt-in only. Use a fresh disposable SQLite path supplied by the owner.
const restartPath = process.env.TASTE_TEST_DB;
test('persistent restart, fixed baseline and revision chain', { skip: !restartPath }, () => {
  let pilot = open(restartPath);
  try {
    assert.deepEqual(pilot.owner.history(), [], 'Use a fresh disposable test database');
    label(pilot.owner, 'persistent');
    label(pilot.owner, 'revision', 'quality', 'speed', 'right', 'persistent');
  } finally { pilot.close(); }
  assert.throws(() => openTasteLearning({ path: restartPath, manualWeights: { speed: 0 } }), /fixed/);
  pilot = openTasteLearning({ path: restartPath });
  try {
    assert.equal(pilot.owner.history().length, 2);
    assert.ok(pilot.owner.inspect('quality').score < 0);
    assert.throws(() => label(pilot.owner, 'persistent'), /Duplicate/);
    assert.throws(() => label(pilot.owner, 'stale', 'quality', 'speed', 'left', 'persistent'), /current/);
    assert.equal(label(pilot.owner, 'next', 'quality', 'speed', 'left', 'revision').seq, 3);
  } finally { pilot.close(); }
});

test('real audit and kernel preserve evidence acceptance across synthetic reranking', async t => {
  const { openKernel } = await import('./kernel.mjs');
  const { runAudit, serializeAudit } = await import('../portable-work-audit/relay.mjs');
  const { createVerifier } = await import('../agent-work-mcp/verifier.mjs');
  const fixture = await runAudit();
  const { bundle, anchor } = serializeAudit(fixture.bundle, fixture.anchor);
  const proof = createVerifier(anchor)(bundle);
  assert.equal(typeof proof.evidence_digest, 'string');
  assert.ok(proof.evidence_digest.length > 0);

  const decisions = [];
  const kernel = openKernel({
    path: ':memory:',
    trustedAnchorText: anchor,
    accept: (g, m) => {
      const accepted = m.value === 42;
      decisions.push({ value: m.value, accepted });
      return accepted;
    }
  });
  t.after(() => kernel.close?.());
  const pilot = open();
  t.after(() => pilot.close());
  for (const metric of ['quality', 'speed']) {
    await kernel.owner.setGoal({
      id: `synthetic-${metric}`,
      version: 1,
      description: `Synthetic ${metric} measurement`,
      criterion: { metric, unit: 'points', min: 0, max: 100 },
      expectedDigest: proof.evidence_digest
    });
  }

  const worker = pilot.wrapWorker(kernel.worker);
  assert.deepEqual(Reflect.ownKeys(worker).sort(), ['propose', 'submit']);
  assert.ok(Object.isFrozen(worker));
  const raw = structuredClone(await kernel.worker.propose(32));
  const before = structuredClone(await worker.propose(32));
  assert.deepEqual(before, raw);
  assert.equal(before.length, 2);
  const [first, second] = before.map(p => p.criterion.metric);
  assert.notEqual(first, second);
  for (let i = 0; i < 4; i++) {
    label(pilot.owner, `synthetic-${i}`, second, first, 'left');
  }
  const after = await worker.propose(32);
  assert.deepEqual(after, [before[1], before[0]]);
  assert.deepEqual(await kernel.worker.propose(32), raw);
  assert.deepEqual(await worker.propose(1), [before[1]]);
  for (const p of after) {
    assert.ok(!Object.hasOwn(p, 'authority_granted') || p.authority_granted === false);
    assert.ok(!Object.hasOwn(p, 'payment_authorized') || p.payment_authorized === false);
  }
  assert.deepEqual(decisions, []);

  const p = after[0];
  const measurement = value => ({
    taskId: p.taskId,
    goalId: p.goalId,
    version: p.version,
    specDigest: p.specDigest,
    metric: p.criterion.metric,
    unit: p.criterion.unit,
    value
  });
  // Both values satisfy the advertised range. Only the independent predicate distinguishes them.
  async function expectRejected() {
    const count = decisions.length;
    let result, threw = false;
    try {
      result = await worker.submit(measurement(41), bundle);
    } catch {
      threw = true;
    }
    assert.deepEqual(decisions.slice(count), [{ value: 41, accepted: false }]);
    assert.ok(threw || result === false || result?.accepted === false || result?.ok === false,
      'Expected an explicit rejection of the wrong measurement');
  }
  await expectRejected();
  for (let i = 0; i < 4; i++) {
    label(pilot.owner, `revised-${i}`, second, first, 'right', `synthetic-${i}`);
  }
  assert.deepEqual(await worker.propose(32), before);
  await expectRejected();
  const count = decisions.length;
  const result = await worker.submit(measurement(42), bundle);
  assert.deepEqual(decisions.slice(count), [{ value: 42, accepted: true }]);
  assert.ok(result === true || result?.accepted === true || result?.ok === true,
    'Expected explicit acceptance of the correct measurement');
});

test('independent repeats count once each and revisions replace only their own root', t => {
  const pilot = open();
  t.after(() => pilot.close());
  const o = pilot.owner;
  label(o, 'a', 'quality', 'speed', 'left');
  label(o, 'b', 'speed', 'quality', 'right');
  label(o, 'c', 'quality', 'speed', 'left');
  assert.deepEqual(o.inspect('quality'), { score: 3 / 5, evidence: 3, status: 'familiar' });
  const revision = label(o, 'd', 'speed', 'quality', 'left', 'a');
  assert.equal(revision.root, 'a');
  assert.deepEqual(o.inspect('quality'), { score: 1 / 5, evidence: 3, status: 'familiar' });
  assert.equal(label(o, 'e', 'quality', 'speed', 'tie', 'd').root, 'a');
  assert.equal(o.inspect('quality').score, 2 / 5);
  assert.equal(o.inspect('speed').score, -2 / 5);
  assert.equal(o.evaluateSynthetic(5).trainingComparisons, 3);
  const saved = o.history();
  assert.throws(() => label(o, 'a'), /Duplicate/);
  assert.throws(() => label(o, 'f', 'quality', 'speed', 'left', 'a'), /current/);
  assert.throws(() => label(o, 'g', 'quality', 'other', 'left', 'e'), /pair/);
  assert.throws(() => label(o, 'h', 'quality', 'speed', 'left', 'missing'), /Unknown/);
  assert.deepEqual(o.history(), saved);
});

test('a long revision chain cannot manufacture familiarity', t => {
  const pilot = open();
  t.after(() => pilot.close());
  const o = pilot.owner;
  label(o, 'r0');
  for (let i = 1; i <= 12; i++) {
    label(o, `r${i}`, 'quality', 'speed', 'left', `r${i - 1}`);
  }
  assert.deepEqual(o.inspect('quality'), { score: 1 / 3, evidence: 1, status: 'low-evidence' });
  const report = o.evaluateSynthetic(1);
  assert.equal(report.excludedLaterRevisions, 12);
  assert.equal(report.learned.total, 0);
  assert.equal(report.learned.coverage, null);
  assert.equal(report.learned.coveredAccuracy, null);
});

test('invalid outcomes and malformed comparisons leave no observations', t => {
  const pilot = open();
  t.after(() => pilot.close());
  const o = pilot.owner;
  const valid = { id: 'valid', left: 'quality', right: 'speed', label: 'left' };
  for (const outcome of [undefined, null, false, true, -1, 0, 1, NaN, '', 'LEFT', 'draw', {}, ['left']]) {
    assert.throws(() => o.compare({ ...valid, label: outcome }), TypeError);
  }
  for (const input of [null, [], {}, { ...valid, right: 'quality' }, { ...valid, id: '' },
    { ...valid, left: 'bad tag' }, { ...valid, right: 'x'.repeat(65) },
    { ...valid, supersedes: null }, { ...valid, value: 42 },
    { ...valid, [Symbol('extra')]: true }, Object.create(valid)]) {
    assert.throws(() => o.compare(input), TypeError);
  }
  let reads = 0;
  assert.throws(() => o.compare({ ...valid, get label() { reads++; return 'left'; } }), TypeError);
  assert.equal(reads, 0);
  assert.deepEqual(o.history(), []);
  assert.equal(o.compare(valid).seq, 1);
  for (const cutoff of [-1, 0.5, NaN, Infinity, '1', null, 2]) {
    assert.throws(() => o.evaluateSynthetic(cutoff), TypeError);
  }
});

test('ties and unfamiliar tags produce honest abstentions', t => {
  const pilot = openTasteLearning({ path: ':memory:', manualWeights: { quality: 1, speed: 1 } });
  t.after(() => pilot.close());
  const o = pilot.owner;
  for (let i = 0; i < 3; i++) label(o, `tie-${i}`, 'quality', 'speed', 'tie');
  assert.deepEqual(o.inspect('unseen'), { score: 0, evidence: 0, status: 'unknown' });
  label(o, 'held-a', 'quality', 'speed', 'left');
  label(o, 'held-b', 'quality', 'unseen', 'right');
  const report = o.evaluateSynthetic(3);
  const expected = { total: 2, covered: 0, abstained: 2, correct: 0, accuracy: 0, coverage: 0, coveredAccuracy: null };
  assert.deepEqual(report.learned, expected);
  assert.deepEqual(report.manual, expected);
});

test('held-out revisions cannot leak into training or replace initial outcomes', t => {
  const pilot = open();
  t.after(() => pilot.close());
  const o = pilot.owner;
  for (let i = 0; i < 3; i++) label(o, `base-${i}`, 'quality', 'speed', 'left');
  label(o, 'held', 'speed', 'quality', 'left');
  label(o, 'held-fix', 'quality', 'speed', 'left', 'held');
  for (let i = 0; i < 3; i++) label(o, `flip-${i}`, 'speed', 'quality', 'left', `base-${i}`);
  const report = o.evaluateSynthetic(3);
  assert.equal(report.trainingComparisons, 3);
  assert.equal(report.excludedLaterRevisions, 4);
  assert.deepEqual(report.learned, { total: 1, covered: 1, abstained: 0, correct: 0, accuracy: 0, coverage: 1, coveredAccuracy: 0 });
  assert.ok(o.inspect('quality').score < 0);
  assert.equal(o.evaluateSynthetic(0).learned.covered, 0);
});

test('uncertain entries remain barriers and sparse shortlists fail explicitly', t => {
  const pilot = open();
  t.after(() => pilot.close());
  train(pilot.owner);
  label(pilot.owner, 'rare', 'rare', 'other', 'left');
  const list = ['speed', 'quality', 'rare', 'speed', 'unseen', 'quality'].map((key, i) => proposal(key, i));
  const worker = pilot.wrapWorker({ propose: () => list, submit() {} });
  assert.deepEqual(worker.propose(32), [list[1], list[0], ...list.slice(2)]);
  assert.deepEqual(worker.propose(0), []);
  for (const limit of [-1, 33, 1.5, NaN, '2']) assert.throws(() => worker.propose(limit), TypeError);
  for (const bad of [new Array(2), [null], [undefined], [42]]) {
    assert.throws(() => pilot.wrapWorker({ propose: () => bad, submit() {} }).propose(), /shortlist/);
  }
});
