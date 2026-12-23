// SPDX-License-Identifier: MIT
import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';
import { DatabaseSync } from 'node:sqlite';
import { openJournal } from './journal.mjs';

const worker = fileURLToPath(new URL('./worker.mjs', import.meta.url));
const id = 'synthetic-1';
const intent = 'produce synthetic sample A';

function temporaryDatabase(t) {
  const dir = mkdtempSync(join(tmpdir(), 'lapin-journal-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return join(dir, 'work.sqlite');
}

function withJournal(filename, fn) {
  const journal = openJournal(filename);
  try { return fn(journal); } finally { journal.close(); }
}

function child(filename, mode, expectedStatus = 0) {
  const run = spawnSync(process.execPath, [worker, mode, filename], {
    encoding: 'utf8', timeout: 10000
  });
  assert.ifError(run.error);
  assert.equal(run.signal, null, run.stderr);
  assert.equal(run.status, expectedStatus, run.stderr);
  return expectedStatus === 0 ? JSON.parse(run.stdout) : undefined;
}

function noEffect(attempt_id, evidence = 'synthetic zero effects') {
  return { attempt_id, outcome: 'confirmed_no_effect', evidence };
}

test('committed begin survives abrupt exit and requires explicit reconciliation', t => {
  const file = temporaryDatabase(t);
  child(file, 'exit-after-begin', 73);
  const reopened = child(file, 'reopen');
  assert.equal(reopened.state, 'in_flight');
  assert.equal(reopened.attempt_id, 1);
  assert.equal(reopened.recommendation, 'needs_reconciliation');
  assert.equal(reopened.result, null);
  assert.equal(reopened.evidence, null);
  assert.deepEqual(child(file, 'history'), [
    { attempt_id: 1, outcome: null, result: null, evidence: null }
  ]);
  withJournal(file, j => {
    assert.throws(() => j.begin(id, intent), /Invalid transition/);
    assert.throws(() => j.reconcile(id, intent), /confirmation/);
    assert.throws(() => j.reconcile(id, intent, noEffect(1, '  ')), /evidence/);
    assert.throws(() => j.reconcile(id, intent, {
      attempt_id: 1, outcome: 'unknown', evidence: 'missing observation'
    }), /confirmation/);
    assert.throws(() => j.reconcile(id, intent, {
      ...noEffect(1), result: 'contradiction'
    }), /confirmation/);
    assert.throws(() => j.reconcile(id, intent, {
      ...noEffect(1), result: null
    }), /confirmation/);
    assert.deepEqual(j.read(id, intent), reopened);
    const ready = j.reconcile(id, intent, noEffect(1));
    assert.equal(ready.state, 'pending');
    assert.equal(ready.recommendation, 'ready');
    assert.equal(ready.attempt_id, 1);
    assert.equal(ready.evidence, 'synthetic zero effects');
  });
});

test('stale completion and both stale confirmations fail after a committed retry', t => {
  const file = temporaryDatabase(t);
  child(file, 'exit-after-no-effect', 73);
  const prior = child(file, 'history');
  assert.deepEqual(prior, [{
    attempt_id: 1, outcome: 'confirmed_no_effect', result: null,
    evidence: 'synthetic zero effects for attempt 1'
  }]);
  child(file, 'exit-after-begin', 73);
  const second = child(file, 'reopen');
  assert.equal(second.attempt_id, 2);
  assert.equal(second.state, 'in_flight');
  assert.equal(second.evidence, null);
  const before = child(file, 'history');
  assert.deepEqual(before, [...prior, {
    attempt_id: 2, outcome: null, result: null, evidence: null
  }]);
  withJournal(file, j => {
    const stale = [
      () => j.complete(id, intent, 1, 'late output', 'late observation'),
      () => j.reconcile(id, intent, noEffect(1, prior[0].evidence)),
      () => j.reconcile(id, intent, {
        attempt_id: 1, outcome: 'confirmed_result', result: 'late output',
        evidence: 'late observation'
      }),
      () => j.complete(id, intent, 3, 'future output', 'future evidence'),
      () => j.reconcile(id, intent, noEffect(3))
    ];
    for (const operation of stale) {
      assert.throws(operation, /Attempt mismatch/);
      assert.deepEqual(j.read(id, intent), second);
      assert.deepEqual(j.history(id, intent), before);
    }
    for (const token of [undefined, null, '2', 0, -1, 1.5, NaN, Infinity,
      Number.MAX_SAFE_INTEGER + 1]) {
      assert.throws(() => j.complete(id, intent, token, 'A', 'fixture'), /attempt_id/);
      assert.throws(() => j.reconcile(id, intent, noEffect(token)), /attempt_id/);
    }
    assert.deepEqual(j.history(id, intent), before);
    const done = j.complete(id, intent, 2, 'current output', 'attempt 2 observation');
    assert.equal(done.state, 'completed');
    assert.equal(done.attempt_id, 2);
    assert.equal(done.result, 'current output');
  });
  assert.deepEqual(child(file, 'history'), [...prior, {
    attempt_id: 2, outcome: 'completed', result: 'current output',
    evidence: 'attempt 2 observation'
  }]);
});

test('committed completion survives abrupt exit without a second output', t => {
  const file = temporaryDatabase(t);
  child(file, 'exit-after-complete', 73);
  const first = child(file, 'reopen');
  assert.deepEqual(child(file, 'reopen'), first);
  assert.equal(first.recommendation, 'return_stored_result');
  assert.equal(first.result, 'sample-A');
  assert.equal(first.attempt_id, 1);
  const history = child(file, 'history');
  assert.deepEqual(history, [{
    attempt_id: 1, outcome: 'completed', result: 'sample-A',
    evidence: 'synthetic observation A'
  }]);
  withJournal(file, j => {
    assert.deepEqual(j.register(id, intent), first);
    assert.throws(() => j.begin(id, intent), /Invalid transition/);
    assert.throws(() => j.complete(id, intent, 1, 'duplicate', 'fixture'), /Invalid transition/);
    assert.throws(() => j.reconcile(id, intent, noEffect(1)), /Invalid transition/);
    assert.throws(() => j.reconcile(id, intent, {
      attempt_id: 1, outcome: 'confirmed_result', result: 'replacement', evidence: 'replacement'
    }), /Invalid transition/);
    assert.equal(j.summary().counts.completed, 1);
    assert.deepEqual(j.read(id, intent), first);
    assert.deepEqual(j.history(id, intent), history);
  });
});

test('explicit result confirmation resolves only the current interrupted attempt', t => {
  const file = temporaryDatabase(t);
  child(file, 'exit-after-begin', 73);
  withJournal(file, j => {
    assert.throws(() => j.reconcile(id, intent, {
      attempt_id: 1, outcome: 'confirmed_result', evidence: 'fixture'
    }), /result/);
    const row = j.reconcile(id, intent, {
      attempt_id: 1, outcome: 'confirmed_result', result: 'observed-A', evidence: 'fixture record 7'
    });
    assert.equal(row.state, 'completed');
    assert.equal(row.evidence, 'fixture record 7');
    assert.equal(row.outcome, 'confirmed_result');
  });
  assert.equal(child(file, 'reopen').result, 'observed-A');
  assert.equal(child(file, 'history')[0].outcome, 'confirmed_result');
});

test('deadline checkpoint survives exit without allocating or resolving an attempt', t => {
  const file = temporaryDatabase(t);
  child(file, 'exit-after-checkpoint', 73);
  const row = child(file, 'reopen');
  assert.equal(row.recommendation, 'resume_checkpoint');
  assert.equal(row.attempt_id, 0);
  assert.deepEqual(child(file, 'history'), []);
  withJournal(file, j => {
    assert.throws(() => j.begin(id, intent), /Invalid transition/);
    assert.throws(() => j.reconcile(id, intent, noEffect(1)), /Invalid transition/);
    assert.equal(j.resume(id, intent).state, 'pending');
    assert.equal(j.begin(id, intent).attempt_id, 1);
    assert.throws(() => j.checkpoint(id, intent), /Invalid transition/);
    assert.throws(() => j.resume(id, intent), /Invalid transition/);
    j.reconcile(id, intent, noEffect(1, 'prior observation'));
    const history = j.history(id, intent);
    assert.equal(j.checkpoint(id, intent).evidence, 'prior observation');
    assert.equal(j.resume(id, intent).attempt_id, 1);
    assert.deepEqual(j.history(id, intent), history);
    assert.equal(j.begin(id, intent).attempt_id, 2);
    assert.deepEqual(j.history(id, intent)[0], history[0]);
  });
});

test('multiple no-effect resolutions remain individually recoverable', t => {
  const file = temporaryDatabase(t);
  for (let n = 1; n <= 3; n++) {
    child(file, 'exit-after-no-effect', 73);
    assert.equal(child(file, 'reopen').attempt_id, n);
  }
  child(file, 'exit-after-complete', 73);
  const rows = child(file, 'history');
  assert.equal(rows.length, 4);
  for (let n = 1; n <= 3; n++) {
    assert.deepEqual(rows[n - 1], {
      attempt_id: n, outcome: 'confirmed_no_effect', result: null,
      evidence: `synthetic zero effects for attempt ${n}`
    });
  }
  assert.equal(rows[3].attempt_id, 4);
  assert.equal(rows[3].outcome, 'completed');
});

test('identity, evidence and transition guards preserve stored state', t => {
  const file = temporaryDatabase(t);
  withJournal(file, j => {
    assert.throws(() => j.read(id, intent), /Unknown/);
    assert.throws(() => j.history(id, intent), /Unknown/);
    assert.throws(() => j.register('', intent), /id/);
    assert.throws(() => j.register(id, ' '), /intent/);
    const initial = j.register(id, intent);
    assert.equal(initial.attempt_id, 0);
    assert.deepEqual(j.register(id, intent), initial);
    assert.throws(() => j.register(id, 'different'), /Intent mismatch/);
    assert.throws(() => j.history(id, 'different'), /Intent mismatch/);
    assert.throws(() => j.begin(id, 'different'), /Intent mismatch/);
    assert.throws(() => j.resume(id, intent), /Invalid transition/);
    assert.throws(() => j.complete(id, intent, 1, 'A', 'fixture'), /Invalid transition/);
    assert.deepEqual(j.read(id, intent), initial);
    j.begin(id, intent);
    assert.throws(() => j.complete(id, intent, 1, 'A'), /evidence/);
    assert.throws(() => j.complete(id, intent, 1, '', 'fixture'), /result/);
    assert.throws(() => j.complete(id, 'different', 1, 'A', 'fixture'), /Intent mismatch/);
    assert.throws(() => j.reconcile(id, 'different', noEffect(1)), /Intent mismatch/);
    assert.equal(j.read(id, intent).state, 'in_flight');
    assert.equal(j.complete(id, intent, 1, 'A', 'fixture').state, 'completed');
    assert.throws(() => j.register(id, 'different'), /Intent mismatch/);
    j.register('other', intent);
    assert.equal(j.begin('other', intent).attempt_id, 1);
    assert.equal(j.history('other', intent)[0].evidence, null);
    assert.equal(j.history(id, intent)[0].evidence, 'fixture');
  });
});

test('attempt and evidence rows reject update, deletion and replacement', t => {
  const file = temporaryDatabase(t);
  child(file, 'exit-after-no-effect', 73);
  const before = child(file, 'history');
  const db = new DatabaseSync(file);
  try {
    db.exec('PRAGMA foreign_keys = ON; PRAGMA recursive_triggers = ON;');
    assert.throws(() => db.exec("UPDATE resolutions SET evidence = 'replacement'"), /append-only/);
    assert.throws(() => db.exec('DELETE FROM resolutions'), /append-only/);
    assert.throws(() => db.exec('UPDATE attempts SET attempt_id = 99'), /append-only/);
    assert.throws(() => db.exec('DELETE FROM attempts'), /append-only/);
    assert.throws(() => db.exec(`
      INSERT OR REPLACE INTO resolutions VALUES
        ('synthetic-1', 1, 'confirmed_no_effect', NULL, 'replacement')
    `), /Attempt mismatch|append-only/);
  } finally { db.close(); }
  assert.deepEqual(child(file, 'history'), before);
});

test('failed resolution rolls back both evidence and state', t => {
  const file = temporaryDatabase(t);
  child(file, 'exit-after-begin', 73);
  const db = new DatabaseSync(file);
  try {
    db.exec(`CREATE TRIGGER synthetic_failure BEFORE UPDATE ON work
      WHEN NEW.state = 'completed'
      BEGIN SELECT RAISE(ABORT, 'synthetic failure'); END;`);
  } finally { db.close(); }
  withJournal(file, j => {
    assert.throws(() => j.complete(id, intent, 1, 'A', 'fixture'), /synthetic failure/);
    assert.equal(j.read(id, intent).state, 'in_flight');
    assert.deepEqual(j.history(id, intent), [
      { attempt_id: 1, outcome: null, result: null, evidence: null }
    ]);
    assert.equal(j.reconcile(id, intent, noEffect(1)).state, 'pending');
  });
});

test('legacy schema is refused without discarding existing evidence', t => {
  const file = temporaryDatabase(t);
  const db = new DatabaseSync(file);
  try {
    db.exec("CREATE TABLE work (id TEXT, evidence TEXT); INSERT INTO work VALUES ('old', 'keep');");
  } finally { db.close(); }
  assert.throws(() => openJournal(file), /Unsupported journal schema/);
  const check = new DatabaseSync(file);
  try {
    assert.equal(check.prepare('SELECT evidence FROM work').get().evidence, 'keep');
    assert.equal(check.prepare('PRAGMA user_version').get().user_version, 0);
  } finally { check.close(); }
});

test('summary asks one question from measured current counts without changing work', t => {
  const file = temporaryDatabase(t);
  withJournal(file, j => {
    assert.match(j.summary().question, /zero recorded/);
    j.register(id, intent);
    assert.match(j.summary().question, /1 pending/);
    j.begin(id, intent);
    j.register('paused', 'another sample');
    j.checkpoint('paused', 'another sample');
    const before = j.read(id, intent);
    const history = j.history(id, intent);
    const report = j.summary();
    assert.deepEqual(report.counts, {
      pending: 0, in_flight: 1, checkpointed: 1, completed: 0
    });
    assert.match(report.question, /1 in-flight/);
    assert.equal(report.question.split('?').length, 2);
    assert.deepEqual(j.summary(), report);
    assert.deepEqual(j.read(id, intent), before);
    assert.deepEqual(j.history(id, intent), history);
    j.complete(id, intent, 1, 'A', 'fixture');
    assert.match(j.summary().question, /1 checkpointed/);
    j.resume('paused', 'another sample');
    j.begin('paused', 'another sample');
    j.complete('paused', 'another sample', 1, 'B', 'fixture B');
    assert.match(j.summary().question, /2 completed/);
  });
});
