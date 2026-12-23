// SPDX-License-Identifier: MIT
import { DatabaseSync } from 'node:sqlite';

function required(value, name) {
  if (typeof value !== 'string' || !value.trim()) {
    throw new TypeError(`${name} must be a nonempty string`);
  }
  return value;
}

function requireAttempt(value) {
  if (!Number.isSafeInteger(value) || value < 1) {
    throw new TypeError('attempt_id must be a positive safe integer');
  }
  return value;
}

const recommendations = {
  pending: 'ready',
  in_flight: 'needs_reconciliation',
  checkpointed: 'resume_checkpoint',
  completed: 'return_stored_result'
};

export function openJournal(filename) {
  const db = new DatabaseSync(filename);
  try {
    db.exec(`
      PRAGMA foreign_keys = ON;
      PRAGMA recursive_triggers = ON;
      PRAGMA synchronous = FULL;
    `);

    const version = db.prepare('PRAGMA user_version').get().user_version;
    const existing = db.prepare(`
      SELECT name FROM sqlite_schema
      WHERE type = 'table' AND name NOT LIKE 'sqlite_%'
    `).all();
    if (version !== 1 && (version !== 0 || existing.length !== 0)) {
      throw new Error('Unsupported journal schema. Use a fresh synthetic database.');
    }

    if (version === 0) {
      db.exec(`
        BEGIN IMMEDIATE;
        CREATE TABLE work (
          id TEXT PRIMARY KEY NOT NULL,
          intent TEXT NOT NULL,
          state TEXT NOT NULL CHECK (state IN
            ('pending', 'in_flight', 'checkpointed', 'completed')),
          attempt_id INTEGER NOT NULL DEFAULT 0
            CHECK (attempt_id BETWEEN 0 AND 9007199254740991),
          CHECK (state IN ('pending', 'checkpointed') OR attempt_id > 0)
        ) STRICT;

        CREATE TABLE attempts (
          work_id TEXT NOT NULL REFERENCES work(id),
          attempt_id INTEGER NOT NULL
            CHECK (attempt_id BETWEEN 1 AND 9007199254740991),
          PRIMARY KEY (work_id, attempt_id)
        ) STRICT;

        CREATE TABLE resolutions (
          work_id TEXT NOT NULL,
          attempt_id INTEGER NOT NULL,
          outcome TEXT NOT NULL CHECK (outcome IN
            ('completed', 'confirmed_result', 'confirmed_no_effect')),
          result TEXT,
          evidence TEXT NOT NULL CHECK (length(evidence) > 0),
          PRIMARY KEY (work_id, attempt_id),
          FOREIGN KEY (work_id, attempt_id)
            REFERENCES attempts(work_id, attempt_id),
          CHECK ((outcome = 'confirmed_no_effect') = (result IS NULL)),
          CHECK (result IS NULL OR length(result) > 0)
        ) STRICT;

        CREATE TRIGGER attempts_no_update BEFORE UPDATE ON attempts
        BEGIN SELECT RAISE(ABORT, 'Attempt history is append-only'); END;
        CREATE TRIGGER attempts_no_delete BEFORE DELETE ON attempts
        BEGIN SELECT RAISE(ABORT, 'Attempt history is append-only'); END;
        CREATE TRIGGER resolutions_no_update BEFORE UPDATE ON resolutions
        BEGIN SELECT RAISE(ABORT, 'Evidence is append-only'); END;
        CREATE TRIGGER resolutions_no_delete BEFORE DELETE ON resolutions
        BEGIN SELECT RAISE(ABORT, 'Evidence is append-only'); END;

        CREATE TRIGGER attempts_current BEFORE INSERT ON attempts
        WHEN NOT EXISTS (
          SELECT 1 FROM work WHERE id = NEW.work_id
            AND state = 'in_flight' AND attempt_id = NEW.attempt_id
        )
        BEGIN SELECT RAISE(ABORT, 'Attempt mismatch'); END;

        CREATE TRIGGER resolutions_current BEFORE INSERT ON resolutions
        WHEN NOT EXISTS (
          SELECT 1 FROM work WHERE id = NEW.work_id
            AND state = 'in_flight' AND attempt_id = NEW.attempt_id
        )
        BEGIN SELECT RAISE(ABORT, 'Attempt mismatch'); END;

        PRAGMA user_version = 1;
        COMMIT;
      `);
    }

    const lookup = db.prepare(`
      SELECT w.id, w.intent, w.state, w.attempt_id,
             r.result, r.evidence, r.outcome
      FROM work AS w LEFT JOIN resolutions AS r
        ON r.work_id = w.id AND r.attempt_id = w.attempt_id
      WHERE w.id = ?
    `);
    const insert = db.prepare(
      "INSERT INTO work (id, intent, state) VALUES (?, ?, 'pending')"
    );
    const move = db.prepare(`
      UPDATE work SET state = ?, attempt_id = ?
      WHERE id = ? AND state = ? AND attempt_id = ?
    `);
    const addAttempt = db.prepare(
      'INSERT INTO attempts (work_id, attempt_id) VALUES (?, ?)'
    );
    const addResolution = db.prepare(`
      INSERT INTO resolutions (work_id, attempt_id, outcome, result, evidence)
      VALUES (?, ?, ?, ?, ?)
    `);
    const listAttempts = db.prepare(`
      SELECT a.attempt_id, r.outcome, r.result, r.evidence
      FROM attempts AS a LEFT JOIN resolutions AS r
        ON r.work_id = a.work_id AND r.attempt_id = a.attempt_id
      WHERE a.work_id = ? ORDER BY a.attempt_id
    `);
    const counts = db.prepare('SELECT state, count(*) AS n FROM work GROUP BY state');

    function transaction(fn) {
      db.exec('BEGIN IMMEDIATE');
      try {
        const value = fn();
        db.exec('COMMIT');
        return value;
      } catch (error) {
        if (db.isTransaction) db.exec('ROLLBACK');
        throw error;
      }
    }

    function read(id, intent) {
      const row = lookup.get(required(id, 'id'));
      required(intent, 'intent');
      if (!row) throw new Error('Unknown work ID');
      if (row.intent !== intent) throw new Error('Intent mismatch');
      return { ...row, recommendation: recommendations[row.state] };
    }

    function history(id, intent) {
      read(id, intent);
      return listAttempts.all(id).map(row => ({ ...row }));
    }

    function register(id, intent) {
      return transaction(() => {
        required(id, 'id');
        required(intent, 'intent');
        if (!lookup.get(id)) insert.run(id, intent);
        return read(id, intent);
      });
    }

    function expectState(row, from, to) {
      if (row.state !== from) {
        throw new Error(`Invalid transition: ${row.state} -> ${to}`);
      }
    }

    function change(row, to, attemptId = row.attempt_id) {
      const written = move.run(to, attemptId, row.id, row.state, row.attempt_id);
      if (written.changes !== 1) throw new Error('Work state changed');
    }

    function begin(id, intent) {
      return transaction(() => {
        const row = read(id, intent);
        expectState(row, 'pending', 'in_flight');
        const next = requireAttempt(row.attempt_id + 1);
        change(row, 'in_flight', next);
        addAttempt.run(id, next);
        return read(id, intent);
      });
    }

    function pauseTransition(id, intent, from, to) {
      return transaction(() => {
        const row = read(id, intent);
        expectState(row, from, to);
        change(row, to);
        return read(id, intent);
      });
    }

    function resolve(id, intent, attemptId, outcome, result, evidence) {
      return transaction(() => {
        const row = read(id, intent);
        const to = outcome === 'confirmed_no_effect' ? 'pending' : 'completed';
        expectState(row, 'in_flight', to);
        if (requireAttempt(attemptId) !== row.attempt_id) {
          throw new Error('Attempt mismatch');
        }
        required(evidence, 'evidence');
        if (outcome === 'confirmed_no_effect') {
          if (result !== undefined) {
            throw new Error('Explicit, consistent confirmation required');
          }
        } else if (outcome === 'completed' || outcome === 'confirmed_result') {
          required(result, 'result');
        } else {
          throw new Error('Explicit, consistent confirmation required');
        }
        addResolution.run(id, attemptId, outcome, result ?? null, evidence);
        change(row, to);
        return read(id, intent);
      });
    }

    function complete(id, intent, attemptId, result, evidence) {
      return resolve(id, intent, attemptId, 'completed', result, evidence);
    }

    function reconcile(id, intent, confirmation) {
      const { attempt_id, outcome, evidence, result } = confirmation ?? {};
      if (outcome !== 'confirmed_result' && outcome !== 'confirmed_no_effect') {
        throw new Error('Explicit, consistent confirmation required');
      }
      return resolve(id, intent, attempt_id, outcome, result, evidence);
    }

    function summary() {
      const totals = { pending: 0, in_flight: 0, checkpointed: 0, completed: 0 };
      for (const { state, n } of counts.all()) totals[state] = n;
      const { in_flight: ambiguous, checkpointed: paused, pending, completed } = totals;
      const question = ambiguous
        ? `What synthetic evidence could resolve the ${ambiguous} in-flight records before any retry?`
        : paused
          ? `Can all ${paused} checkpointed records resume without losing their original intent?`
          : pending
            ? `How many of the ${pending} pending records would remain ambiguous after an interruption immediately following begin?`
            : completed
              ? `Would all ${completed} completed records return identical results after another abrupt process exit?`
              : 'With zero recorded work items, what minimal interruption case would establish a recovery baseline?';
      return { counts: totals, question };
    }

    return {
      register, read, history, begin, complete, reconcile, summary,
      checkpoint: (id, intent) => pauseTransition(id, intent, 'pending', 'checkpointed'),
      resume: (id, intent) => pauseTransition(id, intent, 'checkpointed', 'pending'),
      close: () => db.close()
    };
  } catch (error) {
    if (db.isTransaction) db.exec('ROLLBACK');
    db.close();
    throw error;
  }
}
