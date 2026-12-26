// Local synthetic authority only. The trusted owner controls the anchor
// file independently of authority backups and pins its identity externally.
// No recovery API is provided. An interrupted PENDING transition permanently
// freezes this pair, including when the authority still equals the prior root.
// Never recreate an anchor from an observed authority or an operation head.
import { DatabaseSync } from 'node:sqlite';
import { createHash, randomBytes } from 'node:crypto';

const ANCHOR_SCHEMA = `
  PRAGMA user_version=1;
  CREATE TABLE owner_anchor (
    singleton INTEGER PRIMARY KEY CHECK (singleton=1),
    version INTEGER NOT NULL CHECK (version=1),
    authority_id TEXT NOT NULL,
    generation INTEGER NOT NULL CHECK (generation>0),
    global_root TEXT NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('STABLE','PENDING')),
    prev_root TEXT,
    next_root TEXT,
    transition_id TEXT,
    CHECK (
      (state='STABLE' AND prev_root IS NULL AND next_root IS NULL
        AND transition_id IS NULL)
      OR
      (state='PENDING' AND prev_root IS NOT NULL AND next_root IS NOT NULL
        AND transition_id IS NOT NULL AND prev_root=global_root
        AND next_root<>prev_root)
    )
  ) STRICT;
`;

// Only fixed internal identifiers enter these projections. Reject malformed
// bytes before passing text to JS, including embedded NUL and invalid UTF-8.
// Hex transport also avoids SQLite text conversion losing byte distinctions.
function textColumn(name, limit = 128) {
  return `CASE WHEN typeof(${name})='text'
    AND length(CAST(${name} AS BLOB)) BETWEEN 1 AND ${limit}
    THEN hex(CAST(${name} AS BLOB)) END AS ${name}`;
}

function decode(value) {
  if (typeof value !== 'string') throw new Error('Invalid authority field');
  const bytes = Buffer.from(value, 'hex');
  const text = bytes.toString('utf8');
  if (text.includes('\0') || !Buffer.from(text).equals(bytes)) {
    throw new Error('Invalid authority text');
  }
  return text;
}

function frame(hash, values) {
  const bytes = Buffer.from(JSON.stringify(values), 'utf8');
  const length = Buffer.allocUnsafe(4);
  length.writeUInt32BE(bytes.length);
  hash.update(length).update(bytes);
}

function schemaRows(db) {
  const rows = [];
  for (const row of db.prepare(`
    SELECT ${textColumn('type')}, ${textColumn('name')},
      ${textColumn('tbl_name')}, ${textColumn('sql', 8192)},
      sql IS NULL AS implicit_index
    FROM sqlite_schema LIMIT 33
  `).iterate()) {
    const type = decode(row.type);
    const name = decode(row.name);
    const table = decode(row.tbl_name);
    const sql = row.implicit_index ? null : decode(row.sql);
    rows.push([type, name, table, sql]);
  }
  if (rows.length > 32) throw new Error('Authority schema too large');
  rows.sort((a, b) => {
    const left = JSON.stringify(a);
    const right = JSON.stringify(b);
    return left < right ? -1 : left > right ? 1 : 0;
  });
  return rows;
}

function expectedSchema(sql) {
  const db = new DatabaseSync(':memory:');
  try {
    db.exec(sql);
    return JSON.stringify(schemaRows(db));
  } finally {
    db.close();
  }
}

export function createAnchorProtocol({
  schema, open, close, transaction, requireValue, identifier, digest,
  commitment, record, hex, ZERO, STATES, MAX_EVENTS, MAX_OPERATIONS
}) {
  const authoritySchema = expectedSchema(schema);
  const anchorSchema = expectedSchema(ANCHOR_SCHEMA);

  function verifySchema(db, expected) {
    const rows = schemaRows(db);
    requireValue(JSON.stringify(rows) === expected &&
      db.prepare('PRAGMA user_version').get().user_version === 1 &&
      db.prepare('PRAGMA encoding').get().encoding === 'UTF-8',
    'Authority schema mismatch');
    return rows;
  }

  function identity(row, ctx) {
    requireValue(row && row.singleton === 1 && row.version === 1 &&
      decode(row.authority_id) === ctx.authorityId &&
      row.generation === ctx.generation, 'Authority identity mismatch');
  }

  function root(db, ctx) {
    const hash = createHash('sha256');
    frame(hash, ['synthetic-x402/global-authority/v1']);
    const rows = verifySchema(db, authoritySchema);
    frame(hash, ['schema-version', 1,
      db.prepare('PRAGMA schema_version').get().schema_version]);
    for (const row of rows) frame(hash, ['schema', ...row]);

    const ids = db.prepare(`
      SELECT singleton,version,${textColumn('authority_id')},generation
      FROM authority_identity LIMIT 2
    `).all();
    requireValue(ids.length === 1, 'Missing authority identity');
    identity(ids[0], ctx);
    frame(hash, ['identity', 1, 1, ctx.authorityId, ctx.generation]);

    // Scan bounded table rows directly. Sort only bounded, validated keys
    // in JS. No SQL sort or aggregate over an unbounded authority table.
    const operations = new Map();
    for (const row of db.prepare(`
      SELECT ${textColumn('operation_id')},${textColumn('binding', 71)},
        ${textColumn('state', 16)},${textColumn('head', 71)},seq
      FROM operations NOT INDEXED LIMIT ${MAX_OPERATIONS + 1}
    `).iterate()) {
      const id = identifier(decode(row.operation_id));
      const state = decode(row.state);
      requireValue(operations.size < MAX_OPERATIONS && !operations.has(id) &&
        STATES.has(state) && Number.isSafeInteger(row.seq) &&
        row.seq >= 1 && row.seq <= MAX_EVENTS, 'Invalid authority operation');
      operations.set(id, {
        binding: digest(decode(row.binding)), state,
        head: digest(decode(row.head)), seq: row.seq,
        claim: null, audit: new Map()
      });
    }

    const unique = [new Set(), new Set(), new Set()];
    let claims = 0;
    for (const row of db.prepare(`
      SELECT ${textColumn('operation_id')},${textColumn('binding', 71)},
        ${textColumn('logical_credit', 71)},${textColumn('source_event', 71)},
        ${textColumn('source_receipt', 71)}
      FROM credit_claims NOT INDEXED LIMIT ${MAX_OPERATIONS + 1}
    `).iterate()) {
      const id = identifier(decode(row.operation_id));
      const op = operations.get(id);
      const binding = digest(decode(row.binding));
      requireValue(++claims <= MAX_OPERATIONS && op && !op.claim &&
        binding === op.binding && op.state !== 'READY',
      'Global credit claim mismatch');
      const values = [row.logical_credit, row.source_event, row.source_receipt]
        .map(value => digest(decode(value)));
      for (const [index, value] of values.entries()) {
        requireValue(!unique[index].has(value), 'Duplicate credit claim');
        unique[index].add(value);
      }
      op.claim = [binding, ...values];
    }

    // Keep only bounded record commitments and headers in memory. The
    // record commitment includes every ciphertext byte, nonce and tag.
    let audits = 0;
    for (const row of db.prepare(`
      SELECT ${textColumn('operation_id')},seq,
        ${textColumn('prev_digest', 71)},${textColumn('nonce', 24)},
        ${textColumn('ciphertext', 8192)},${textColumn('tag', 32)}
      FROM audit NOT INDEXED LIMIT ${MAX_OPERATIONS * MAX_EVENTS + 1}
    `).iterate()) {
      const id = identifier(decode(row.operation_id));
      const op = operations.get(id);
      requireValue(++audits <= MAX_OPERATIONS * MAX_EVENTS &&
        op && Number.isSafeInteger(row.seq) && row.seq >= 1 &&
        row.seq <= op.seq && !op.audit.has(row.seq),
      'Invalid global audit sequence');
      const entry = {
        seq: row.seq, prev_digest: digest(decode(row.prev_digest)),
        nonce: decode(row.nonce), ciphertext: decode(row.ciphertext),
        tag: decode(row.tag)
      };
      hex(entry.nonce, 12);
      hex(entry.tag, 16);
      requireValue(entry.ciphertext.length >= 2 &&
        entry.ciphertext.length % 2 === 0);
      hex(entry.ciphertext, entry.ciphertext.length / 2);
      const head = commitment(record({ operationCommitment: commitment(id) },
        entry));
      op.audit.set(row.seq, [entry.prev_digest, entry.nonce, head]);
    }

    requireValue(!db.prepare('PRAGMA foreign_key_check').get(),
      'Authority foreign key mismatch');
    for (const id of [...operations.keys()].sort()) {
      const op = operations.get(id);
      requireValue(op.audit.size === op.seq &&
        (op.state === 'QUARANTINED' ||
          Boolean(op.claim) === (op.state !== 'READY')) &&
        (op.state !== 'READY' || op.seq === 1) &&
        (op.state !== 'RESERVED' || op.seq === 2) &&
        (!['CREATED', 'UNKNOWN'].includes(op.state) || op.seq === 3) &&
        (op.state !== 'QUARANTINED' || op.seq === (op.claim ? 3 : 2)),
      'Global operation state mismatch');
      frame(hash, ['operation', id, op.binding, op.state, op.head, op.seq]);
      if (op.claim) frame(hash, ['claim', id, ...op.claim]);
      let head = ZERO;
      const nonces = new Set();
      for (let seq = 1; seq <= op.seq; seq++) {
        const entry = op.audit.get(seq);
        requireValue(entry && entry[0] === head && !nonces.has(entry[1]),
          'Global audit chain mismatch');
        nonces.add(entry[1]);
        head = entry[2];
        frame(hash, ['audit-record-v1', id, seq, ...entry]);
      }
      requireValue(head === op.head, 'Global audit head mismatch');
    }
    return 'sha256:' + hash.digest('hex');
  }

  const PENDING = Symbol('owner pending');
  const sleeper = new Int32Array(new SharedArrayBuffer(4));

  function stable(anchor, ctx, pendingRoot) {
    verifySchema(anchor, anchorSchema);
    const rows = anchor.prepare(`
      SELECT singleton,version,${textColumn('authority_id')},generation,
        ${textColumn('global_root', 71)},${textColumn('state', 8)},
        ${textColumn('prev_root', 71)},${textColumn('next_root', 71)},
        ${textColumn('transition_id', 64)},
        prev_root IS NULL AND next_root IS NULL AND transition_id IS NULL
          AS cleared
      FROM owner_anchor LIMIT 2
    `).all();
    requireValue(rows.length === 1, 'Missing owner anchor');
    identity(rows[0], ctx);
    const row = rows[0];
    const state = decode(row.state);
    const prior = digest(decode(row.global_root));
    if (state === 'PENDING' && pendingRoot !== undefined) {
      const prev = digest(decode(row.prev_root));
      const next = digest(decode(row.next_root));
      const token = decode(row.transition_id);
      requireValue(prev === prior && next !== prev &&
        /^[0-9a-f]{64}$/.test(token), 'Invalid owner anchor PENDING');
      const current = pendingRoot();
      requireValue(current === prev || current === next,
        'Global authority root mismatch');
      return PENDING;
    }
    requireValue(state === 'STABLE' && row.cleared === 1,
      'Owner anchor PENDING or invalid');
    return prior;
  }

  // Only the initial, pre-action check can return this private sentinel.
  // Both transactions and the anchor handle are released before sleeping.
  function awaitStable(attempt) {
    const deadline = process.hrtime.bigint() + 2_000_000_000n;
    for (;;) {
      const result = attempt();
      if (result !== PENDING) return result;
      const remaining = deadline - process.hrtime.bigint();
      requireValue(remaining > 0n, 'Owner anchor PENDING');
      Atomics.wait(sleeper, 0, 0, Math.min(10, Number(remaining) / 1e6));
      requireValue(process.hrtime.bigint() < deadline,
        'Owner anchor PENDING');
    }
  }

  function initialize(ctx) {
    const db = open(ctx.path, false);
    let anchor;
    try {
      anchor = open(ctx.anchorPath, false);
      const initial = transaction(db, () => {
        db.exec(schema);
        db.prepare('INSERT INTO authority_identity VALUES(1,1,?,?)')
          .run(ctx.authorityId, ctx.generation);
        return root(db, ctx);
      });
      transaction(db, () => {
        requireValue(root(db, ctx) === initial);
        transaction(anchor, () => {
          anchor.exec(ANCHOR_SCHEMA);
          anchor.prepare(`
            INSERT INTO owner_anchor VALUES(1,1,?,?,?,'STABLE',NULL,NULL,NULL)
          `).run(ctx.authorityId, ctx.generation, initial);
          requireValue(stable(anchor, ctx) === initial);
        });
      });
    } finally {
      try { close(anchor); } finally { close(db); }
    }
  }

  function phase(ctx, stage, point) {
    // Trusted synchronous crash fixture only. No key, root or payload.
    // The return value cannot choose an outcome or override any check.
    if (ctx.phase !== undefined) {
      requireValue(ctx.phase(stage, point) === undefined,
        'Expected synchronous test phase');
    }
  }

  function checked(db, ctx, action, immediate) {
    const attempt = () => transaction(db, () => {
      const anchor = open(ctx.anchorPath, true);
      try {
        return transaction(anchor, () => {
          const prior = stable(anchor, ctx,
            immediate ? () => root(db, ctx) : undefined);
          if (prior === PENDING) return PENDING;
          requireValue(root(db, ctx) === prior, 'Global authority root mismatch');
          return action();
        }, false);
      } finally {
        close(anchor);
      }
    }, immediate);
    return immediate ? awaitStable(attempt) : attempt();
  }

  function write(db, ctx, stage, action) {
    const attempt = () => writeOnce(db, ctx, stage, action);
    return stage === 'admission' ? awaitStable(attempt) : attempt();
  }

  function writeOnce(db, ctx, stage, action) {
    let anchor;
    let prior;
    let next;
    let token;
    try {
      const result = transaction(db, () => {
        anchor = open(ctx.anchorPath, false);
        prior = transaction(anchor, () => stable(anchor, ctx,
          stage === 'admission' ? () => root(db, ctx) : undefined), false);
        if (prior === PENDING) return PENDING;
        requireValue(root(db, ctx) === prior, 'Global authority root mismatch');
        const value = action();
        next = root(db, ctx);
        if (next === prior) return value;
        token = randomBytes(32).toString('hex');
        transaction(anchor, () => {
          requireValue(stable(anchor, ctx) === prior, 'Stale owner anchor');
          const change = anchor.prepare(`
            UPDATE owner_anchor SET state='PENDING',prev_root=?,
              next_root=?,transition_id=?
            WHERE singleton=1 AND version=1 AND authority_id=?
              AND generation=? AND state='STABLE' AND global_root=?
              AND prev_root IS NULL AND next_root IS NULL
              AND transition_id IS NULL
          `).run(prior, next, token, ctx.authorityId, ctx.generation, prior);
          requireValue(change.changes === 1, 'Owner anchor CAS failed');
        });
        phase(ctx, stage, 'pending');
        return value;
      });
      if (token !== undefined) {
        phase(ctx, stage, 'committed');
        // Durable PENDING excludes admissions across the COMMIT gap.
        // Reacquire BEGIN IMMEDIATE before validating the committed root.
        // Only this writer may stabilize its exact transition.
        transaction(db, () => {
          requireValue(root(db, ctx) === next, 'Committed root mismatch');
          transaction(anchor, () => {
            verifySchema(anchor, anchorSchema);
            const change = anchor.prepare(`
              UPDATE owner_anchor SET state='STABLE',global_root=?,
                prev_root=NULL,next_root=NULL,transition_id=NULL
              WHERE singleton=1 AND version=1 AND authority_id=?
                AND generation=? AND state='PENDING' AND global_root=?
                AND prev_root=? AND next_root=? AND transition_id=?
            `).run(next, ctx.authorityId, ctx.generation, prior,
              prior, next, token);
            requireValue(change.changes === 1 && stable(anchor, ctx) === next,
              'Owner stabilization CAS failed');
          });
        });
      }
      return result;
    } finally {
      close(anchor);
    }
  }

  return Object.freeze({
    initialize, write, phase,
    read: (db, ctx, action) => checked(db, ctx, action, false),
    dispatch: (db, ctx, action) => checked(db, ctx, action, true)
  });
}
