import { DatabaseSync } from 'node:sqlite';
import { createHash } from 'node:crypto';
import { createVerifier } from '../agent-work-mcp/verifier.mjs';

/** @typedef {{metric:string, unit:string, min:number, max:number}} Criterion */
/** @typedef {{id:string, version:number, description:string, criterion:Criterion, expectedDigest:string}} Goal */
/** @typedef {{taskId:string, goalId:string, version:number, specDigest:string, metric:string, unit:string, value:number}} Measurement */
/** @typedef {{tag:string, weight:number, examples:string[]}} Taste */

const hash = value => createHash('sha256').update(JSON.stringify(value)).digest('hex');
const hex = /^[a-f0-9]{64}$/;
const name = /^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$/;
const deny = Object.freeze({ authority_granted: false, payment_authorized: false });

function check(ok, message = 'invalid input') {
  if (!ok) throw new Error(message);
}

function record(x, keys) {
  check(x !== null && typeof x === 'object' && Object.getPrototypeOf(x) === Object.prototype);
  check(Reflect.ownKeys(x).length === keys.length && keys.every(k => {
    const d = Object.getOwnPropertyDescriptor(x, k);
    return d && d.enumerable && 'value' in d;
  }));
}

function text(x) {
  return typeof x === 'string' && x.length > 0 && x.isWellFormed();
}

function str(x, max = 512) {
  check(text(x) && x.length <= max && x.trim() === x && !/[\x00-\x1f\x7f]/.test(x));
  return x;
}

function id(x) { check(name.test(str(x, 64))); return x; }
function digest(x) { check(hex.test(str(x, 64))); return x; }
function integer(x, lo = -Number.MAX_SAFE_INTEGER, hi = Number.MAX_SAFE_INTEGER) {
  check(Number.isSafeInteger(x) && !Object.is(x, -0) && x >= lo && x <= hi);
  return x;
}

function examplesOf(xs) {
  check(Array.isArray(xs) && Object.getPrototypeOf(xs) === Array.prototype);
  const length = integer(xs.length, 0, 8);
  check(Reflect.ownKeys(xs).length === length + 1);
  const out = [];
  for (let i = 0; i < length; i++) {
    const d = Object.getOwnPropertyDescriptor(xs, String(i));
    check(d && d.enumerable && 'value' in d);
    out.push(str(d.value, 256));
  }
  return out;
}

function criterion(c) {
  record(c, ['metric', 'unit', 'min', 'max']);
  const out = { metric: id(c.metric), unit: id(c.unit), min: integer(c.min), max: integer(c.max) };
  check(out.min <= out.max);
  return out;
}

function measurement(m) {
  record(m, ['taskId', 'goalId', 'version', 'specDigest', 'metric', 'unit', 'value']);
  return { taskId: digest(m.taskId), goalId: id(m.goalId), version: integer(m.version, 1),
    specDigest: digest(m.specDigest), metric: id(m.metric), unit: id(m.unit), value: integer(m.value) };
}

/**
 * The trusted local owner retains owner and close. Give workers only worker.
 * Inputs are ordinary data in a trusted JS runtime, not hostile executable proxies.
 *
 * Agent Work VERIFIED establishes protocol verification against the configured
 * anchor. The evidence digest does not commit an arbitrary Measurement, prove
 * its semantic truth, or authorize an action. The owner must independently
 * establish the measurement using trusted information available to accept.
 * A predicate that merely checks plausibility cannot establish observation.
 *
 * accept must be synchronous, pure, non-reentrant and independently trusted.
 * Only accepted results are committed. Evidence is consumed once per database.
 * Historical acceptance records a past decision, even after revocation.
 * Taste weights rank proposals only. Examples are inert owner-authored data.
 *
 * @param {{path:string, trustedAnchorText:string, accept:(goal:Goal, result:Measurement)=>boolean}} options
 */
export function openKernel({ path, trustedAnchorText, accept }) {
  check(text(path) && !path.includes('\0') && typeof accept === 'function');
  check(text(trustedAnchorText));
  const verify = createVerifier(trustedAnchorText);
  const db = new DatabaseSync(path);
  const sql = s => db.prepare(s);

  function transaction(fn) {
    db.exec('BEGIN IMMEDIATE');
    try {
      const value = fn();
      db.exec('COMMIT');
      return value;
    } catch (error) {
      try { db.exec('ROLLBACK'); } catch { /* SQLite may already have rolled back. */ }
      throw error;
    }
  }

  try {
    db.exec(`
      PRAGMA busy_timeout = 5000;
      PRAGMA foreign_keys = ON;
      PRAGMA journal_mode = WAL;
      PRAGMA synchronous = FULL;
    `);
    transaction(() => {
      db.exec(`
        CREATE TABLE IF NOT EXISTS goals (
          id TEXT NOT NULL, version INTEGER NOT NULL, spec TEXT NOT NULL,
          task TEXT NOT NULL UNIQUE, revoked INTEGER NOT NULL DEFAULT 0,
          PRIMARY KEY(id, version)
        ) STRICT;
        CREATE TABLE IF NOT EXISTS outcomes (
          task TEXT PRIMARY KEY REFERENCES goals(task), result TEXT NOT NULL,
          evidence TEXT NOT NULL, accepted INTEGER NOT NULL CHECK(accepted IN (0,1))
        ) STRICT;
        CREATE TABLE IF NOT EXISTS taste_revisions (
          tag TEXT NOT NULL, version INTEGER NOT NULL CHECK(version > 0),
          weight INTEGER NOT NULL CHECK(weight BETWEEN -100 AND 100),
          examples TEXT NOT NULL, PRIMARY KEY(tag, version)
        ) STRICT;
      `);
      if (sql("SELECT 1 FROM sqlite_schema WHERE type='table' AND name='taste'").get()) {
        db.exec(`
          INSERT INTO taste_revisions(tag,version,weight,examples)
            SELECT tag,1,weight,examples FROM taste;
          DROP TABLE taste;
        `);
      }
      check(!sql(`SELECT 1 FROM outcomes WHERE accepted=1
        GROUP BY evidence HAVING count(*)>1 LIMIT 1`).get(),
        'duplicate accepted evidence in existing database');
      db.exec(`CREATE UNIQUE INDEX IF NOT EXISTS accepted_evidence_once
        ON outcomes(evidence) WHERE accepted=1`);
    });
  } catch (error) {
    try { db.close(); } catch { /* Preserve the initialization error. */ }
    throw error;
  }

  const latest = goalId => sql('SELECT * FROM goals WHERE id=? ORDER BY version DESC LIMIT 1').get(goalId);
  const outcome = task => sql('SELECT * FROM outcomes WHERE task=? AND accepted=1').get(task);

  function active(m) {
    const row = latest(m.goalId);
    check(row && !row.revoked && row.version === m.version && row.task === m.taskId, 'stale or revoked task');
    const goal = JSON.parse(row.spec);
    check(hash(goal) === m.specDigest && goal.criterion.metric === m.metric && goal.criterion.unit === m.unit, 'task mismatch');
    return goal;
  }

  function receipt(row) {
    return { ...deny, result: JSON.parse(row.result), evidence_digest: row.evidence,
      proof: 'VERIFIED', accepted: row.accepted === 1 };
  }

  const owner = Object.freeze({
    /** @param {Goal} input */
    setGoal(input) {
      record(input, ['id', 'version', 'description', 'criterion', 'expectedDigest']);
      const goal = { id: id(input.id), version: integer(input.version, 1), description: str(input.description),
        criterion: criterion(input.criterion), expectedDigest: digest(input.expectedDigest) };
      const task = hash(['observation-v1', hash(goal)]);
      return transaction(() => {
        check(goal.version === (latest(goal.id)?.version ?? 0) + 1, 'version conflict');
        sql('INSERT INTO goals(id,version,spec,task) VALUES(?,?,?,?)')
          .run(goal.id, goal.version, JSON.stringify(goal), task);
        return task;
      });
    },
    revoke(goalId, version) {
      id(goalId); integer(version, 1);
      transaction(() => {
        const row = latest(goalId);
        check(row && row.version === version && !row.revoked, 'stale or revoked goal');
        sql('UPDATE goals SET revoked=1 WHERE id=? AND version=?').run(goalId, version);
      });
    },
    /** @param {Taste} t */
    setTaste(t) {
      record(t, ['tag', 'weight', 'examples']);
      const tag = id(t.tag), weight = integer(t.weight, -100, 100);
      const examples = JSON.stringify(examplesOf(t.examples));
      return transaction(() => {
        const previous = sql('SELECT version FROM taste_revisions WHERE tag=? ORDER BY version DESC LIMIT 1').get(tag);
        const version = integer((previous?.version ?? 0) + 1, 1);
        sql('INSERT INTO taste_revisions(tag,version,weight,examples) VALUES(?,?,?,?)')
          .run(tag, version, weight, examples);
        return version;
      });
    },
    /** Latest preferences, or the complete correction history of one tag. */
    taste(tag) {
      const rows = tag === undefined
        ? sql(`SELECT t.* FROM taste_revisions t WHERE NOT EXISTS
            (SELECT 1 FROM taste_revisions n WHERE n.tag=t.tag AND n.version>t.version)
            ORDER BY t.tag COLLATE BINARY`).all()
        : sql('SELECT * FROM taste_revisions WHERE tag=? ORDER BY version').all(id(tag));
      return rows.map(t => ({ ...t, examples: JSON.parse(t.examples) }));
    },
    history(goalId) {
      return sql(`SELECT g.spec,g.task,g.revoked,o.result,o.evidence,o.accepted FROM goals g
        LEFT JOIN outcomes o ON o.task=g.task WHERE g.id=? ORDER BY g.version`).all(id(goalId))
        .map(r => ({ goal: JSON.parse(r.spec), taskId: r.task, revoked: !!r.revoked,
          outcome: r.result === null ? null : receipt(r) }));
    }
  });

  const worker = Object.freeze({
    propose(limit = 8) {
      integer(limit, 1, 32);
      return sql(`SELECT g.spec,g.task FROM goals g
        WHERE g.revoked=0 AND NOT EXISTS (SELECT 1 FROM goals n WHERE n.id=g.id AND n.version>g.version)
        AND NOT EXISTS (SELECT 1 FROM outcomes o WHERE o.task=g.task AND o.accepted=1)
        ORDER BY coalesce((SELECT t.weight FROM taste_revisions t
          WHERE t.tag=json_extract(g.spec,'$.criterion.metric')
          ORDER BY t.version DESC LIMIT 1),0) DESC,g.id COLLATE BINARY LIMIT ?`).all(limit).map(row => {
          const g = JSON.parse(row.spec);
          return { ...deny, kind: 'synthetic-observation', taskId: row.task, goalId: g.id,
            version: g.version, specDigest: hash(g), description: g.description, criterion: g.criterion };
        });
    },
    /** @param {Measurement} input @param {string} bundle */
    async submit(input, bundle) {
      const m = measurement(input), encoded = JSON.stringify(m);
      check(typeof bundle === 'string' && bundle.length > 0 && bundle.length <= 1048576
        && bundle.isWellFormed() && Buffer.byteLength(bundle) <= 1048576, 'invalid bundle');
      const goal = active(m);
      const proof = await verify(bundle);
      check(proof?.status === 'VERIFIED' && proof.authority_granted === false && proof.payment_authorized === false
        && proof.evidence_digest === goal.expectedDigest, 'untrusted evidence');
      const evidence = goal.expectedDigest;
      return transaction(() => {
        const current = active(m);
        check(current.expectedDigest === evidence, 'evidence mismatch');
        const prior = outcome(m.taskId);
        if (prior) {
          check(prior.result === encoded && prior.evidence === evidence, 'conflicting result');
          return receipt(prior);
        }
        check(!sql('SELECT 1 FROM outcomes WHERE evidence=? AND accepted=1').get(evidence), 'evidence already used');
        const { min, max } = current.criterion;
        Object.freeze(current.criterion);
        const decision = accept(Object.freeze(current), Object.freeze(m));
        if (decision instanceof Promise) decision.catch(() => {});
        check(typeof decision === 'boolean', 'invalid owner decision');
        if (!decision || m.value < min || m.value > max) {
          return receipt({ result: encoded, evidence, accepted: 0 });
        }
        sql(`INSERT INTO outcomes(task,result,evidence,accepted) VALUES(?,?,?,1)
          ON CONFLICT(task) DO UPDATE SET result=excluded.result,evidence=excluded.evidence,accepted=1
          WHERE outcomes.accepted=0`).run(m.taskId, encoded, evidence);
        return receipt(outcome(m.taskId));
      });
    }
  });
  return Object.freeze({ owner, worker, close: () => db.close() });
}
