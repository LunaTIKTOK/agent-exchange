// SPDX-License-Identifier: MIT
import { DatabaseSync } from 'node:sqlite';

const TAG = /^[a-zA-Z0-9][a-zA-Z0-9_.:-]{0,63}$/;
const ID = /^[a-zA-Z0-9][a-zA-Z0-9_.:-]{0,95}$/;
const MIN_EVIDENCE = 3;
const MAX_TAGS = 256;
const MAX_LABELS = 100000;

function check(condition, message) {
  if (!condition) throw new TypeError(message);
}

function record(value, keys) {
  check(value && typeof value === 'object' && !Array.isArray(value), 'Expected object');
  const proto = Object.getPrototypeOf(value);
  check(proto === Object.prototype || proto === null, 'Invalid object prototype');
  for (const k of Reflect.ownKeys(value)) {
    check(keys.includes(k), 'Unexpected field');
    const descriptor = Object.getOwnPropertyDescriptor(value, k);
    check(descriptor && Object.hasOwn(descriptor, 'value'), 'Expected data field');
  }
}

function tag(value) {
  check(typeof value === 'string' && TAG.test(value), 'Invalid metric tag');
  return value;
}

function identifier(value) {
  check(typeof value === 'string' && ID.test(value), 'Invalid label ID');
  return value;
}

function weights(value) {
  check(value && typeof value === 'object' && !Array.isArray(value), 'Expected manual weights');
  const keys = Reflect.ownKeys(value);
  record(value, keys);
  check(keys.length > 0 && keys.length <= MAX_TAGS, 'Invalid manual weight count');
  const entries = keys.map(k => {
    tag(k);
    const w = value[k];
    check(Number.isFinite(w) && Math.abs(w) <= 1000, 'Invalid manual weight');
    return [k, w];
  });
  entries.sort(([a], [b]) => a < b ? -1 : a > b ? 1 : 0);
  return JSON.stringify(entries);
}

function pair(a, b) {
  tag(a);
  tag(b);
  check(a !== b, 'A comparison needs distinct tags');
  return a < b ? [a, b] : [b, a];
}

function current(rows) {
  const active = new Map();
  for (const row of rows) active.set(row.a + '|' + row.b + '|' + row.root, row);
  return [...active.values()].sort((x, y) => x.seq - y.seq);
}

// Each independent comparison contributes at most one signed observation per tag.
function fit(rows) {
  const stats = new Map();
  function add(key, outcome) {
    const s = stats.get(key) ?? { sum: 0, count: 0 };
    s.sum += outcome;
    s.count++;
    stats.set(key, s);
  }
  for (const r of current(rows)) {
    add(r.a, r.sign);
    add(r.b, -r.sign);
  }
  return key => {
    const s = stats.get(key);
    if (!s) return { score: 0, evidence: 0, status: 'unknown' };
    return {
      score: s.sum / (s.count + 2),
      evidence: s.count,
      status: s.count < MIN_EVIDENCE ? 'low-evidence' : 'familiar'
    };
  };
}

function learnedChoice(model, a, b) {
  const x = model(a), y = model(b);
  if (x.status !== 'familiar' || y.status !== 'familiar') return 0;
  return Math.sign(x.score - y.score);
}

function summarize(rows, predict) {
  let covered = 0, correct = 0;
  for (const row of rows) {
    const choice = predict(row.a, row.b);
    if (choice !== 0) {
      covered++;
      if (choice === row.sign) correct++;
    }
  }
  const total = rows.length;
  return {
    total, covered, abstained: total - covered, correct,
    accuracy: total ? correct / total : null,
    coverage: total ? covered / total : null,
    coveredAccuracy: covered ? correct / covered : null
  };
}

export function openTasteLearning(options) {
  record(options, ['path', 'manualWeights']);
  check(Object.hasOwn(options, 'path'), 'Missing SQLite path');
  const path = options.path;
  const manualWeights = Object.hasOwn(options, 'manualWeights') ? options.manualWeights : undefined;
  check(typeof path === 'string' && path.length > 0 && path.length <= 4096 &&
    !path.includes('\0') && !/^file:/i.test(path), 'Invalid SQLite path');
  const supplied = manualWeights === undefined ? undefined : weights(manualWeights);
  const db = new DatabaseSync(path);
  let closed = false;
  const transaction = fn => {
    db.exec('BEGIN IMMEDIATE');
    try {
      const result = fn();
      db.exec('COMMIT');
      return result;
    } catch (error) {
      db.exec('ROLLBACK');
      throw error;
    }
  };

  try {
    db.exec('PRAGMA foreign_keys=ON; PRAGMA trusted_schema=OFF; PRAGMA temp_store=MEMORY; PRAGMA busy_timeout=3000;');
    const manual = transaction(() => {
      db.exec(`
        CREATE TABLE IF NOT EXISTS taste_config (
          singleton INTEGER PRIMARY KEY CHECK(singleton=1),
          baseline TEXT NOT NULL
        ) STRICT;
        CREATE TABLE IF NOT EXISTS taste_labels (
          seq INTEGER PRIMARY KEY AUTOINCREMENT,
          id TEXT NOT NULL UNIQUE,
          root TEXT NOT NULL,
          a TEXT NOT NULL,
          b TEXT NOT NULL,
          sign INTEGER NOT NULL CHECK(sign IN (-1,0,1)),
          supersedes TEXT UNIQUE REFERENCES taste_labels(id),
          CHECK(a < b)
        ) STRICT;
        CREATE TRIGGER IF NOT EXISTS taste_no_update BEFORE UPDATE ON taste_labels
          BEGIN SELECT RAISE(ABORT,'append only'); END;
        CREATE TRIGGER IF NOT EXISTS taste_no_delete BEFORE DELETE ON taste_labels
          BEGIN SELECT RAISE(ABORT,'append only'); END;
        CREATE TRIGGER IF NOT EXISTS taste_config_no_update BEFORE UPDATE ON taste_config
          BEGIN SELECT RAISE(ABORT,'fixed baseline'); END;
        CREATE TRIGGER IF NOT EXISTS taste_config_no_delete BEFORE DELETE ON taste_config
          BEGIN SELECT RAISE(ABORT,'fixed baseline'); END;
      `);
      let stored = db.prepare('SELECT baseline FROM taste_config WHERE singleton=1').get()?.baseline;
      if (stored === undefined) {
        check(supplied !== undefined, 'Manual weights required before collecting labels');
        db.prepare('INSERT INTO taste_config VALUES(1,?)').run(supplied);
        stored = supplied;
      }
      check(supplied === undefined || supplied === stored, 'Manual baseline is fixed');
      return new Map(JSON.parse(stored));
    });

    const history = db.prepare('SELECT seq,id,root,a,b,sign,supersedes FROM taste_labels ORDER BY seq');
    const lookup = db.prepare('SELECT * FROM taste_labels WHERE id=?');
    const successor = db.prepare('SELECT id FROM taste_labels WHERE supersedes=?');
    const insert = db.prepare('INSERT INTO taste_labels(id,root,a,b,sign,supersedes) VALUES(?,?,?,?,?,?)');
    const latest = db.prepare('SELECT COALESCE(MAX(seq),0) AS seq FROM taste_labels');
    const known = db.prepare('SELECT a AS tag FROM taste_labels UNION SELECT b FROM taste_labels');
    const rows = () => history.all().map(r => ({ ...r }));

    function compare(input) {
      record(input, ['id', 'left', 'right', 'label', 'supersedes']);
      check(['id', 'left', 'right', 'label'].every(k => Object.hasOwn(input, k)), 'Missing comparison field');
      const { id, left, right, label } = input;
      const supersedes = Object.hasOwn(input, 'supersedes') ? input.supersedes : undefined;
      identifier(id);
      const [a, b] = pair(left, right);
      check(label === 'left' || label === 'right' || label === 'tie', 'Invalid label');
      if (supersedes !== undefined) identifier(supersedes);
      const sign = label === 'tie' ? 0 : ((label === 'left' ? left : right) === a ? 1 : -1);
      return transaction(() => {
        check(!lookup.get(id), 'Duplicate label ID');
        check(latest.get().seq < MAX_LABELS, 'Label limit reached');
        let root = id;
        if (supersedes !== undefined) {
          const previous = lookup.get(supersedes);
          check(previous, 'Unknown revision target');
          check(previous.a === a && previous.b === b, 'Revision pair differs');
          check(!successor.get(supersedes), 'Revision target is no longer current');
          root = previous.root;
        } else {
          const tags = new Set(known.all().map(r => r.tag));
          tags.add(a);
          tags.add(b);
          check(tags.size <= MAX_TAGS, 'Tag limit reached');
        }
        const result = insert.run(id, root, a, b, sign, supersedes ?? null);
        return { seq: result.lastInsertRowid, id, root, a, b, sign, supersedes: supersedes ?? null };
      });
    }

    function inspect(key) {
      tag(key);
      return fit(rows())(key);
    }

    function evaluateSynthetic(cutoff) {
      check(Number.isSafeInteger(cutoff) && cutoff >= 0, 'Invalid cutoff');
      const all = rows();
      check(cutoff <= (all.at(-1)?.seq ?? 0), 'Cutoff exceeds history');
      const training = all.filter(r => r.seq <= cutoff);
      const model = fit(training);
      // Only first observations are test cases. Later revisions never rewrite a test target.
      const heldout = all.filter(r => r.seq > cutoff && r.supersedes === null);
      return {
        syntheticOnly: true,
        cutoff,
        trainingComparisons: current(training).length,
        excludedLaterRevisions: all.filter(r => r.seq > cutoff && r.supersedes !== null).length,
        learned: summarize(heldout, (a, b) => learnedChoice(model, a, b)),
        manual: summarize(heldout, (a, b) => manual.has(a) && manual.has(b)
          ? Math.sign(manual.get(a) - manual.get(b)) : 0)
      };
    }

    function wrapWorker(worker) {
      check(worker && typeof worker.propose === 'function' && typeof worker.submit === 'function', 'Invalid worker');
      const propose = worker.propose.bind(worker);
      const submit = worker.submit.bind(worker);
      function rank(shortlist, limit) {
        check(Array.isArray(shortlist) && shortlist.length <= 32, 'Invalid kernel shortlist');
        const model = fit(rows());
        const entries = Array.from(shortlist, (proposal, index) => {
          check(proposal !== null && typeof proposal === 'object' && !Array.isArray(proposal), 'Invalid kernel shortlist entry');
          const key = proposal?.criterion?.metric;
          const state = typeof key === 'string' && TAG.test(key) ? model(key) : null;
          return { proposal, index, state };
        });
        // Uncertain entries are barriers. Stable sorting within each familiar run
        // preserves manual ordering across every uncertain comparison.
        for (let start = 0; start < entries.length;) {
          if (entries[start].state?.status !== 'familiar') { start++; continue; }
          let end = start + 1;
          while (end < entries.length && entries[end].state?.status === 'familiar') end++;
          const run = entries.slice(start, end).sort((x, y) =>
            y.state.score - x.state.score || x.index - y.index);
          entries.splice(start, run.length, ...run);
          start = end;
        }
        return entries.slice(0, limit).map(e => e.proposal);
      }
      return Object.freeze({
        propose(limit = 8) {
          check(Number.isInteger(limit) && limit >= 0 && limit <= 32, 'Limit must be 0..32');
          const result = propose(32);
          return result && typeof result.then === 'function'
            ? result.then(list => rank(list, limit)) : rank(result, limit);
        },
        submit
      });
    }

    return Object.freeze({
      owner: Object.freeze({ compare, history: rows, inspect, evaluateSynthetic }),
      wrapWorker,
      close() { if (!closed) { db.close(); closed = true; } }
    });
  } catch (error) {
    db.close();
    throw error;
  }
}
