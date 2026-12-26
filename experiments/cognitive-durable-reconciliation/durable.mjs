// durable.mjs
import { DatabaseSync } from 'node:sqlite';
import {
  createCipheriv, createDecipheriv, randomBytes
} from 'node:crypto';
import {
  realpathSync, statSync, existsSync, openSync, closeSync, lstatSync
} from 'node:fs';
import { isAbsolute, dirname, resolve } from 'node:path';
import { types } from 'node:util';
import { createAnchorProtocol } from './global-anchor.mjs';
import {
  createGuard, commitment
} from '../cognitive-x402-guard/guard.mjs';
import { verifyDelivery } from '../inam-delivery-interop/verifier.mjs';

// Synthetic local boundary only. The host owns the immutable configuration,
// SDK, external key, monotonic clock, filesystem and independent head anchor.
// The owner separately protects anchorPath against rollback, replacement and
// unauthorized writes. Its backup domain must exclude the authority file.
// File identity checks cannot establish that operational separation. A joint
// rollback, compromised host or distributed writer is outside this boundary.
// The receiver owns the separate ledger and its signing keys. The host must
// exclude file replacement, alternate authority copies and filesystem tricks.
// SQLite exclusion is local to this authority file. There is no remote
// settlement, identity assurance, payment, recovery or finality guarantee.

const ZERO = 'sha256:' + '0'.repeat(64);
const HASH = /^sha256:[0-9a-f]{64}(?![\s\S])/;
const ID = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}(?![\s\S])/;
const AMOUNT = /^(?:0|[1-9][0-9]{0,17})(?![\s\S])/;
const MAX_EVENTS = 8;
const MAX_OPERATIONS = 1024;
const URL = 'https://synthetic.invalid/ledger/credit';
const STATES = new Set([
  'READY', 'QUARANTINED', 'RESERVED', 'CREATED', 'UNKNOWN'
]);

function requireValue(condition, message = 'Durable validation failed') {
  if (!condition) throw new Error(message);
}

// Reuse the guard's bounded, descriptor-safe JSON validation before copying.
// No getter, proxy, hidden member or non-JSON value reaches JSON.stringify.
function copy(value) {
  commitment(value);
  return JSON.parse(JSON.stringify(value));
}

function fields(value, names) {
  requireValue(value !== null && typeof value === 'object' &&
    !Array.isArray(value) &&
    Object.keys(value).length === names.length &&
    names.every(name => Object.hasOwn(value, name)));
}

function identifier(value) {
  requireValue(typeof value === 'string' && ID.test(value));
  return value;
}

function digest(value) {
  requireValue(typeof value === 'string' && HASH.test(value));
  return value;
}

function amount(value) {
  requireValue(typeof value === 'string' && AMOUNT.test(value));
  return BigInt(value);
}

function expiry(value) {
  requireValue(Number.isSafeInteger(value) && value > 0);
}

function trustedPath(value) {
  requireValue(typeof value === 'string' && value.length <= 4096 &&
    value.isWellFormed() && !value.includes('\0') && isAbsolute(value));
  requireValue(resolve(value) === value, 'Expected normalized absolute path');
  return value;
}

function checkComponents(path) {
  let current = trustedPath(path);
  for (;;) {
    requireValue(!lstatSync(current).isSymbolicLink(),
      'Symlinks are not permitted');
    const parent = dirname(current);
    if (parent === current) break;
    current = parent;
  }
}

function existingFile(path) {
  checkComponents(path);
  const resolved = realpathSync.native(trustedPath(path));
  const stat = statSync(resolved, { bigint: true });
  requireValue(stat.isFile(), 'Expected a regular SQLite file');
  return { resolved, stat };
}

function distinct(a, b) {
  requireValue(a.resolved !== b.resolved &&
    !(a.stat.dev === b.stat.dev && a.stat.ino === b.stat.ino),
  'SQLite stores must be separate files');
}

function secret(key) {
  requireValue(Buffer.isBuffer(key) && !types.isProxy(key) &&
    key.length === 32, 'Invalid audit key');
  return Buffer.from(key);
}

function validateIntent(intent) {
  fields(intent, [
    'ledgerId', 'workId', 'account', 'asset',
    'expectedAtomic', 'beforeAtomic'
  ]);
  for (const name of ['ledgerId', 'workId', 'account', 'asset']) {
    identifier(intent[name]);
  }
  requireValue(amount(intent.expectedAtomic) > 0n);
  amount(intent.beforeAtomic);
}

function validateOwner(input) {
  const owner = copy(input);
  fields(owner, ['grant', 'intent', 'ledgerPin', 'ledgerPath']);
  trustedPath(owner.ledgerPath);
  validateIntent(owner.intent);

  const g = owner.grant;
  fields(g, [
    'operationId', 'scope', 'method', 'requestDigest', 'expiresAt',
    'paymentRequired', 'selectedRequirements', 'prior'
  ]);
  identifier(g.operationId);
  identifier(g.scope);
  requireValue(typeof g.method === 'string' &&
    /^[A-Z]{1,16}(?![\s\S])/.test(g.method));
  digest(g.requestDigest);
  expiry(g.expiresAt);

  const p = g.prior;
  fields(p, [
    'receiptId', 'requesterId', 'workerId', 'jobId',
    'observedDigest', 'criterion', 'evidenceExpiresAt'
  ]);
  digest(p.receiptId);
  digest(p.observedDigest);
  identifier(p.requesterId);
  identifier(p.workerId);
  identifier(p.jobId);
  requireValue(p.requesterId !== p.workerId);
  expiry(p.evidenceExpiresAt);
  fields(p.criterion, ['kind', 'expectedCurrency', 'expectedTicker']);
  requireValue(p.criterion.kind === 'report-fields-v1' &&
    typeof p.criterion.expectedCurrency === 'string' &&
    /^[A-Z]{3}(?![\s\S])/.test(p.criterion.expectedCurrency) &&
    typeof p.criterion.expectedTicker === 'string' &&
    /^[A-Z]{1,10}(?![\s\S])/.test(p.criterion.expectedTicker));

  const q = g.paymentRequired;
  const qFields = ['x402Version', 'resource', 'accepts'];
  if (Object.hasOwn(q, 'extensions')) {
    qFields.push('extensions');
    fields(q.extensions, []);
  }
  fields(q, qFields);
  fields(q.resource, ['url', 'description']);
  requireValue(q.x402Version === 2 &&
    typeof q.resource.url === 'string' &&
    q.resource.url.length <= 256 &&
    !/[\x00-\x20\x7f\\#]/.test(q.resource.url) &&
    /^https:\/\/(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*synthetic\.invalid(?:[/?]|$)/i
      .test(q.resource.url) &&
    typeof q.resource.description === 'string' &&
    q.resource.description.trim().length > 0 &&
    q.resource.description.length <= 256 &&
    Array.isArray(q.accepts) && q.accepts.length === 1);
  const url = new globalThis.URL(q.resource.url);
  requireValue(url.protocol === 'https:' && !url.username &&
    !url.password && !url.port && !url.hash &&
    (url.hostname === 'synthetic.invalid' ||
      url.hostname.endsWith('.synthetic.invalid')));

  const r = q.accepts[0];
  fields(r, [
    'scheme', 'network', 'asset', 'amount', 'payTo',
    'maxTimeoutSeconds', 'extra'
  ]);
  requireValue(r.scheme === 'exact' && r.network === 'synthetic:local');
  for (const value of [r.asset, r.payTo]) {
    requireValue(typeof value === 'string' &&
      /^synthetic-[A-Za-z0-9._-]{1,64}(?![\s\S])/.test(value));
  }
  requireValue(amount(r.amount) > 0n && r.amount.length <= 16 &&
    Number.isSafeInteger(r.maxTimeoutSeconds) &&
    r.maxTimeoutSeconds >= 1 && r.maxTimeoutSeconds <= 300);
  fields(r.extra, []);
  requireValue(commitment(g.selectedRequirements) === commitment(r));

  const pin = owner.ledgerPin;
  fields(pin, [
    'receiptId', 'requesterId', 'workerId', 'jobId', 'expiresAt'
  ]);
  digest(pin.receiptId);
  identifier(pin.requesterId);
  identifier(pin.workerId);
  identifier(pin.jobId);
  requireValue(pin.requesterId !== pin.workerId &&
    pin.receiptId !== p.receiptId);
  expiry(pin.expiresAt);
  return owner;
}

function makeClock(clock) {
  requireValue(typeof clock === 'function');
  let last = -1;
  return () => {
    const now = clock();
    requireValue(Number.isSafeInteger(now) && now >= 0 && now >= last,
      'Invalid trusted clock');
    last = now;
    return now;
  };
}

function fresh(owner, clock) {
  const now = clock();
  requireValue(now < owner.grant.expiresAt &&
    now < owner.grant.prior.evidenceExpiresAt &&
    now < owner.ledgerPin.expiresAt, 'Expired synthetic authorization');
}

function close(db) {
  if (!db) return;
  try {
    if (db.isTransaction) db.exec('ROLLBACK');
  } finally {
    db.close();
  }
}

function open(path, readOnly) {
  existingFile(path);
  const db = new DatabaseSync(path, {
    readOnly,
    timeout: 5000,
    enableDoubleQuotedStringLiterals: false,
    allowExtension: false
  });
  try {
    db.exec('PRAGMA trusted_schema=OFF; PRAGMA busy_timeout=5000');
    if (readOnly) db.exec('PRAGMA query_only=ON');
    requireValue(db.prepare('PRAGMA journal_mode').get().journal_mode ===
      'delete', 'DELETE journal required');
    if (!readOnly) {
      db.exec('PRAGMA synchronous=FULL; PRAGMA foreign_keys=ON');
      requireValue(db.prepare('PRAGMA synchronous').get().synchronous === 2 &&
        db.prepare('PRAGMA foreign_keys').get().foreign_keys === 1);
    }
    return db;
  } catch (error) {
    close(db);
    throw error;
  }
}

function transaction(db, action, write = true) {
  db.exec(write ? 'BEGIN IMMEDIATE' : 'BEGIN');
  try {
    const result = action();
    db.exec('COMMIT');
    return result;
  } catch (error) {
    if (db.isTransaction) db.exec('ROLLBACK');
    throw error;
  }
}

// Reject non-text storage, embedded NULs and oversized source values before
// allowing them into the observation. The trusted receiver supplies the schema.
function column(name) {
  return `CASE WHEN typeof(${name})='text'
    AND length(CAST(${name} AS BLOB)) BETWEEN 1 AND 128
    AND instr(${name}, char(0))=0 THEN ${name} END AS ${name}`;
}

function readObservation(db, intent) {
  const identities = db.prepare(`
    SELECT ${column('ledger_id')} FROM ledger_identity LIMIT 2
  `).all();
  requireValue(identities.length === 1 &&
    identifier(identities[0].ledger_id) === intent.ledgerId,
  'Unknown ledger identity');

  const balances = db.prepare(`
    SELECT ${['account', 'asset', 'before_atomic', 'after_atomic']
      .map(column).join(',')}
    FROM balance_snapshot
    WHERE account COLLATE BINARY = ? AND asset COLLATE BINARY = ?
    LIMIT 2
  `).all(intent.account, intent.asset);
  requireValue(balances.length === 1, 'Missing or ambiguous balance');
  const b = balances[0];
  identifier(b.account);
  identifier(b.asset);
  amount(b.before_atomic);
  amount(b.after_atomic);

  const rows = db.prepare(`
    SELECT ${['event_id', 'work_id', 'account', 'asset', 'amount_atomic']
      .map(column).join(',')}
    FROM credits WHERE work_id COLLATE BINARY = ?
    ORDER BY event_id COLLATE BINARY LIMIT 3
  `).all(intent.workId);

  const credits = rows.map(row => {
    amount(row.amount_atomic);
    return {
      eventId: identifier(row.event_id),
      workId: identifier(row.work_id),
      account: identifier(row.account),
      asset: identifier(row.asset),
      amountAtomic: row.amount_atomic
    };
  });
  requireValue(new Set(credits.map(row => row.eventId)).size ===
    credits.length, 'Duplicate event identity');

  const request = {
    ledgerId: intent.ledgerId,
    workId: intent.workId,
    account: intent.account,
    asset: intent.asset,
    expectedAtomic: intent.expectedAtomic,
    beforeAtomic: intent.beforeAtomic
  };
  const response = {
    ledgerId: identities[0].ledger_id,
    balance: {
      account: b.account,
      asset: b.asset,
      beforeAtomic: b.before_atomic,
      afterAtomic: b.after_atomic
    },
    credits
  };

  return {
    observed: {
      request: {
        method: 'POST',
        url: URL,
        body: JSON.stringify(request)
      },
      response: {
        status: 200,
        body: JSON.stringify(response)
      }
    },
    response
  };
}

// Only for the independent synthetic observer. No transport is performed.
// runDurable reconstructs its own observation inside a different transaction.
export function observeLedger({ ledgerPath, intent }) {
  const declared = copy(intent);
  validateIntent(declared);
  const file = existingFile(ledgerPath);
  const db = open(file.resolved, true);
  try {
    return transaction(db, () =>
      readObservation(db, declared).observed, false);
  } finally {
    close(db);
  }
}

function reconcile(intent, response) {
  requireValue(response.ledgerId === intent.ledgerId &&
    response.credits.length === 1, 'Expected exactly one source credit');
  const credit = response.credits[0];
  const balance = response.balance;
  requireValue(credit.workId === intent.workId &&
    credit.account === intent.account && credit.asset === intent.asset &&
    balance.account === intent.account && balance.asset === intent.asset &&
    balance.beforeAtomic === intent.beforeAtomic &&
    amount(credit.amountAtomic) === amount(intent.expectedAtomic) &&
    amount(balance.afterAtomic) - amount(balance.beforeAtomic) ===
      amount(credit.amountAtomic), 'Credit conservation failed');
}

function authenticate(pin, receipt, observed) {
  requireValue(receipt !== null && typeof receipt === 'object' &&
    !Array.isArray(receipt) &&
    receipt.receiptId === pin.receiptId &&
    receipt.agentA?.id === pin.requesterId &&
    receipt.agentB?.id === pin.workerId &&
    receipt.jobId === pin.jobId &&
    verifyDelivery(receipt, observed).verdict === 'weighs-against-claim',
  'Independent delivery verification failed');
}

const SCHEMA = `
  PRAGMA user_version=1;
  CREATE TABLE authority_identity (
    singleton INTEGER PRIMARY KEY CHECK (singleton=1),
    version INTEGER NOT NULL CHECK (version=1),
    authority_id TEXT NOT NULL,
    generation INTEGER NOT NULL CHECK (generation>0)
  ) STRICT;

  CREATE TABLE operations (
    operation_id TEXT PRIMARY KEY,
    binding TEXT NOT NULL,
    state TEXT NOT NULL CHECK (
      state IN ('READY','QUARANTINED','RESERVED','CREATED','UNKNOWN')
    ),
    head TEXT NOT NULL,
    seq INTEGER NOT NULL CHECK (seq BETWEEN 0 AND 8)
  ) STRICT;

  CREATE TABLE credit_claims (
    operation_id TEXT PRIMARY KEY REFERENCES operations(operation_id),
    binding TEXT NOT NULL,
    logical_credit TEXT NOT NULL UNIQUE,
    source_event TEXT NOT NULL UNIQUE,
    source_receipt TEXT NOT NULL UNIQUE
  ) STRICT;

  CREATE TRIGGER credit_claims_no_update
    BEFORE UPDATE ON credit_claims
    BEGIN SELECT RAISE(ABORT, 'Immutable credit claim'); END;
  CREATE TRIGGER credit_claims_no_delete
    BEFORE DELETE ON credit_claims
    BEGIN SELECT RAISE(ABORT, 'Immutable credit claim'); END;

  CREATE TABLE audit (
    operation_id TEXT NOT NULL REFERENCES operations(operation_id),
    seq INTEGER NOT NULL CHECK (seq BETWEEN 1 AND 8),
    prev_digest TEXT NOT NULL,
    nonce TEXT NOT NULL CHECK (length(nonce)=24),
    ciphertext TEXT NOT NULL CHECK (length(ciphertext) BETWEEN 2 AND 8192),
    tag TEXT NOT NULL CHECK (length(tag)=32),
    PRIMARY KEY (operation_id, seq),
    UNIQUE (operation_id, nonce)
  ) STRICT;
`;

const protocol = createAnchorProtocol({
  schema: SCHEMA, open, close, transaction, requireValue, identifier,
  digest, commitment, record, hex, ZERO, STATES, MAX_EVENTS, MAX_OPERATIONS
});

function configuration({ path, anchorPath, authorityId, generation }) {
  trustedPath(path);
  trustedPath(anchorPath);
  identifier(authorityId);
  expiry(generation);
  requireValue(path !== anchorPath, 'Distinct anchor path required');
  return Object.freeze({ path, anchorPath, authorityId, generation });
}

function stores(config, ledgerPath) {
  const authority = existingFile(config.path);
  const anchor = existingFile(config.anchorPath);
  distinct(authority, anchor);
  if (ledgerPath !== undefined && existsSync(ledgerPath)) {
    const ledger = existingFile(ledgerPath);
    distinct(authority, ledger);
    distinct(anchor, ledger);
  }
  return { authority, anchor };
}

// Trusted owner action only. Reserve both names before installing either
// schema. Never remove, overwrite or complete a partially initialized pair.
export function initializeAuthority(options) {
  const config = configuration(options);
  const names = [config.path, config.anchorPath];
  for (const name of names) {
    checkComponents(dirname(name));
    requireValue(lstatSync(name, { throwIfNoEntry: false }) === undefined,
      'Bootstrap requires two absent files');
  }
  for (const name of names) closeSync(openSync(name, 'wx', 0o600));
  stores(config);
  protocol.initialize(config);
}

function context(options, input, key) {
  const config = configuration(options);
  const owner = validateOwner(input);
  const id = owner.grant.operationId;
  stores(config, owner.ledgerPath);
  const phase = options.testPhase;
  requireValue(phase === undefined || typeof phase === 'function');
  return {
    ...config,
    phase,
    owner,
    id,
    operationCommitment: commitment(id),
    binding: commitment(owner),
    key: secret(key)
  };
}

function authority(ctx, readOnly) {
  // A missing receiver remains a scoped denial. Both authority stores
  // are mandatory even for nonauthorizing inspection.
  const files = stores(ctx, ctx.owner.ledgerPath);
  return open(files.authority.resolved, readOnly);
}

function aad(ctx, seq, prevDigest) {
  return Buffer.from(JSON.stringify([
    1, ctx.operationCommitment, seq, prevDigest
  ]), 'utf8');
}

function record(ctx, row) {
  return {
    version: 1,
    operationCommitment: ctx.operationCommitment,
    seq: row.seq,
    prevDigest: row.prev_digest,
    nonce: row.nonce,
    ciphertext: row.ciphertext,
    tag: row.tag
  };
}

function hex(value, bytes) {
  requireValue(typeof value === 'string' &&
    value.length === bytes * 2 && !/[^0-9a-f]/.test(value),
  'Invalid encrypted audit encoding');
  return Buffer.from(value, 'hex');
}

function logicalCredit(ctx) {
  const { ledgerId, workId } = ctx.owner.intent;
  return commitment({ ledgerId, workId });
}

function eventFor(ctx, state, reason, details, schemeCalls) {
  return {
    state,
    reason,
    binding: ctx.binding,
    observation: details.observation ?? null,
    receiptId: details.receiptId ?? null,
    quote: details.quote ?? null,
    evidence: details.evidence ?? null,
    logicalCredit: details.logicalCredit ?? null,
    sourceEvent: details.sourceEvent ?? null,
    sourceReceipt: details.sourceReceipt ?? null,
    schemeCalls
  };
}

function validateEvent(ctx, event, previous) {
  fields(event, [
    'state', 'reason', 'binding', 'observation', 'receiptId',
    'quote', 'evidence', 'logicalCredit', 'sourceEvent',
    'sourceReceipt', 'schemeCalls'
  ]);
  requireValue(event.binding === ctx.binding && STATES.has(event.state));
  identifier(event.reason);
  for (const name of ['observation', 'receiptId', 'quote', 'evidence']) {
    if (event[name] !== null) digest(event[name]);
  }
  requireValue(event.schemeCalls === 0 || event.schemeCalls === 1 ||
    event.schemeCalls === null);

  const transitions = {
    INITIAL: ['READY'],
    READY: ['QUARANTINED', 'RESERVED'],
    RESERVED: ['CREATED', 'QUARANTINED', 'UNKNOWN']
  };
  requireValue(transitions[previous?.state ?? 'INITIAL']
    ?.includes(event.state), 'Invalid durable transition');

  if (event.state === 'READY') {
    requireValue(event.reason === 'provisioned' &&
      event.schemeCalls === 0 && event.observation === null &&
      event.receiptId === null && event.quote === null &&
      event.evidence === null);
  }
  if (event.state === 'RESERVED') {
    requireValue(event.observation !== null &&
      event.receiptId === ctx.owner.ledgerPin.receiptId &&
      event.logicalCredit === logicalCredit(ctx) &&
      event.sourceReceipt === commitment(ctx.owner.ledgerPin.receiptId) &&
      event.quote === commitment(ctx.owner.grant.paymentRequired) &&
      event.evidence !== null && event.schemeCalls === 0);
    digest(event.sourceEvent);
  } else if (previous?.state !== 'RESERVED') {
    requireValue(event.logicalCredit === null &&
      event.sourceEvent === null && event.sourceReceipt === null);
  }
  if (previous?.state === 'RESERVED') {
    for (const name of [
      'observation', 'receiptId', 'quote', 'evidence',
      'logicalCredit', 'sourceEvent', 'sourceReceipt'
    ]) {
      requireValue(event[name] === previous[name]);
    }
  }
  if (event.state === 'CREATED') requireValue(event.schemeCalls === 1);
  if (event.state === 'QUARANTINED') requireValue(event.schemeCalls === 0);
}

function readChain(db, ctx, expectedHead, observedOnly = false) {
  if (!observedOnly) digest(expectedHead);
  const op = db.prepare(`
    SELECT binding,state,head,seq FROM operations WHERE operation_id=?
  `).get(ctx.id);
  requireValue(op && op.binding === ctx.binding &&
    STATES.has(op.state) && Number.isInteger(op.seq) &&
    op.seq >= 1 && op.seq <= MAX_EVENTS, 'Unknown owner operation');
  digest(op.head);

  const rows = db.prepare(`
    SELECT seq,prev_digest,nonce,ciphertext,tag
    FROM audit WHERE operation_id=? ORDER BY seq LIMIT 9
  `).all(ctx.id);
  requireValue(rows.length === op.seq && rows.length <= MAX_EVENTS,
    'Incomplete audit');

  let head = ZERO;
  const events = [];
  const nonces = new Set();
  for (const [index, row] of rows.entries()) {
    requireValue(row.seq === index + 1 && row.prev_digest === head &&
      !nonces.has(row.nonce), 'Audit chain mismatch');
    nonces.add(row.nonce);
    const nonce = hex(row.nonce, 12);
    const tag = hex(row.tag, 16);
    requireValue(typeof row.ciphertext === 'string' &&
      row.ciphertext.length >= 2 && row.ciphertext.length <= 8192 &&
      row.ciphertext.length % 2 === 0);
    const ciphertext = hex(row.ciphertext, row.ciphertext.length / 2);
    const decipher = createDecipheriv('aes-256-gcm', ctx.key, nonce, {
      authTagLength: 16
    });
    decipher.setAAD(aad(ctx, row.seq, head));
    decipher.setAuthTag(tag);
    const plaintext = Buffer.concat([
      decipher.update(ciphertext), decipher.final()
    ]).toString('utf8');
    const event = copy(JSON.parse(plaintext));
    requireValue(JSON.stringify(event) === plaintext);
    validateEvent(ctx, event, events.at(-1));
    events.push(Object.freeze(event));
    head = commitment(record(ctx, row));
  }
  requireValue(head === op.head && events.at(-1).state === op.state,
    'Authority and audit disagree');
  if (!observedOnly) {
    requireValue(head === expectedHead, 'Trusted audit head mismatch');
  }
  const reserved = events.find(event => event.state === 'RESERVED');
  const claim = db.prepare(`
    SELECT binding,logical_credit,source_event,source_receipt
    FROM credit_claims WHERE operation_id=?
  `).get(ctx.id);
  const claimMatches = reserved
    ? claim !== undefined && claim.binding === ctx.binding &&
      claim.logical_credit === reserved.logicalCredit &&
      claim.source_event === reserved.sourceEvent &&
      claim.source_receipt === reserved.sourceReceipt
    : claim === undefined;
  requireValue(claimMatches, 'Credit claim and audit disagree');
  return { state: op.state, head, seq: op.seq, events, claimMatches };
}

function append(db, ctx, previous, event) {
  requireValue(previous.seq < MAX_EVENTS, 'Audit full');
  validateEvent(ctx, event, previous.events.at(-1));
  const seq = previous.seq + 1;
  const nonce = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', ctx.key, nonce, {
    authTagLength: 16
  });
  cipher.setAAD(aad(ctx, seq, previous.head));
  const ciphertext = Buffer.concat([
    cipher.update(JSON.stringify(event), 'utf8'), cipher.final()
  ]);
  const row = {
    seq,
    prev_digest: previous.head,
    nonce: nonce.toString('hex'),
    ciphertext: ciphertext.toString('hex'),
    tag: cipher.getAuthTag().toString('hex')
  };
  const head = commitment(record(ctx, row));
  db.prepare(`
    INSERT INTO audit(operation_id,seq,prev_digest,nonce,ciphertext,tag)
    VALUES(?,?,?,?,?,?)
  `).run(ctx.id, seq, previous.head, row.nonce, row.ciphertext, row.tag);

  const result = db.prepare(`
    UPDATE operations SET state=?,head=?,seq=?
    WHERE operation_id=? AND binding=? AND state=? AND head=? AND seq=?
  `).run(event.state, head, seq, ctx.id, ctx.binding, previous.state,
    previous.head, previous.seq);
  requireValue(result.changes === 1, 'Reservation compare-and-swap failed');
  return { state: event.state, head, schemeCalls: event.schemeCalls };
}

// Provisioning is exclusively an owner action. Persist its returned digest
// independently before admission. Never reconstruct a lost anchor from SQLite.
export function provision(options) {
  const { owner, key, clock = Date.now } = options;
  const ctx = context(options, owner, key);
  let db;
  try {
    makeClock(clock)();
    existingFile(ctx.owner.ledgerPath);
    db = authority(ctx, false);
    return protocol.write(db, ctx, 'provision', () => {
      const count = db.prepare(`
        SELECT count(*) AS n FROM
          (SELECT 1 FROM operations LIMIT 1024)
      `).get().n;
      requireValue(count < MAX_OPERATIONS, 'Authority capacity reached');
      db.prepare(`
        INSERT INTO operations(operation_id,binding,state,head,seq)
        VALUES(?,?,'READY',?,0)
      `).run(ctx.id, ctx.binding, ZERO);
      return append(db, ctx, {
        state: 'READY', head: ZERO, seq: 0, events: []
      }, eventFor(ctx, 'READY', 'provisioned', {}, 0)).head;
    });
  } finally {
    close(db);
    ctx.key.fill(0);
  }
}

function readOwner(options, observedOnly) {
  const { owner, key, expectedHead } = options;
  const ctx = context(options, owner, key);
  let db;
  try {
    db = authority(ctx, true);
    return protocol.read(db, ctx, () =>
      readChain(db, ctx, expectedHead, observedOnly));
  } finally {
    close(db);
    ctx.key.fill(0);
  }
}

export function inspect(options) {
  const observedOnly = options.expectedHead === undefined;
  const result = readOwner(options, observedOnly);
  const state = result.state === 'RESERVED' || !result.claimMatches
    ? 'UNKNOWN' : result.state;
  if (observedOnly) {
    return Object.freeze({
      state,
      storedState: result.state,
      observedHead: result.head,
      anchored: false,
      authorizing: false
    });
  }
  return Object.freeze({
    state,
    storedState: result.state,
    head: result.head,
    anchored: true,
    authorizing: false
  });
}

export function readAudit(options) {
  const result = readOwner(options, false);
  return Object.freeze({
    head: result.head,
    state: result.state,
    events: Object.freeze(result.events)
  });
}

// An interrupted reservation remains permanently consumed. A reader must
// never convert RESERVED into a retry, including during another live dispatch.
// A trusted host may independently anchor a reservation while investigating
// a crash. A database-observed digest alone cannot establish completeness.
export async function runDurable(options) {
  const {
    owner, key, expectedHead, x402Client, quote, evidence,
    ledgerReceipt, clock = Date.now, afterReserved
  } = options;
  const ctx = context(options, owner, key);
  let db;
  let ledger;
  try {
    digest(expectedHead);
    requireValue(typeof x402Client === 'function' &&
      (afterReserved === undefined || typeof afterReserved === 'function'));
    const now = makeClock(clock);
    db = authority(ctx, false);
    const details = {};
    let q;
    let e;

    const admission = protocol.write(db, ctx, 'admission', () => {
      const previous = readChain(db, ctx, expectedHead);
      if (previous.state !== 'READY') {
        return {
          state: previous.state === 'RESERVED' ? 'UNKNOWN' : previous.state,
          head: previous.head,
          schemeCalls: 0,
          blocked: true
        };
      }

      let reason = 'invalid-input';
      let eventId;
      try {
        q = copy(quote);
        details.quote = commitment(q);
        e = copy(evidence);
        details.evidence = commitment(e);
        fields(e, ['receipt', 'observed']);
        const receipt = copy(ledgerReceipt);
        if (typeof receipt?.receiptId === 'string' &&
            HASH.test(receipt.receiptId)) {
          details.receiptId = receipt.receiptId;
        }

        reason = 'owner-quote-mismatch';
        requireValue(details.quote ===
          commitment(ctx.owner.grant.paymentRequired));
        reason = 'expired-authorization';
        fresh(ctx.owner, now);

        reason = 'ledger-unavailable';
        const file = existingFile(ctx.owner.ledgerPath);
        distinct(existingFile(ctx.path), file);
        distinct(existingFile(ctx.anchorPath), file);
        ledger = open(file.resolved, true);
        ledger.exec('BEGIN');

        reason = 'invalid-ledger-snapshot';
        const { observed, response } =
          readObservation(ledger, ctx.owner.intent);
        details.observation = commitment(observed);

        reason = 'ledger-receipt-denied';
        authenticate(ctx.owner.ledgerPin, receipt, observed);

        reason = 'credit-contradiction';
        reconcile(ctx.owner.intent, response);
        eventId = response.credits[0].eventId;
        reason = 'expired-authorization';
        fresh(ctx.owner, now);
      } catch {
        return append(db, ctx, previous,
          eventFor(ctx, 'QUARANTINED', reason, details, 0));
      }

      const claim = {
        logicalCredit: logicalCredit(ctx),
        sourceEvent: commitment({ ledgerId: ctx.owner.intent.ledgerId, eventId }),
        sourceReceipt: commitment(details.receiptId)
      };
      const inserted = db.prepare(`
        INSERT INTO credit_claims(
          operation_id,binding,logical_credit,source_event,source_receipt
        ) VALUES(?,?,?,?,?)
        ON CONFLICT DO NOTHING
      `).run(ctx.id, ctx.binding, claim.logicalCredit,
        claim.sourceEvent, claim.sourceReceipt);
      if (inserted.changes !== 1) {
        return append(db, ctx, previous,
          eventFor(ctx, 'QUARANTINED', 'credit-already-reserved',
            details, 0));
      }

      Object.assign(details, claim);
      return append(db, ctx, previous,
        eventFor(ctx, 'RESERVED', 'credit-verified', details, 0));
    });

    if (admission.state !== 'RESERVED') return Object.freeze(admission);

    // The authority COMMIT has completed. The separate DELETE-journal
    // ledger still holds its read transaction throughout native creation.
    // The trusted test seam has no arguments and cannot authorize a retry.
    let guard;
    let state = 'UNKNOWN';
    let reason = 'dispatch-uncertain';
    let calls = null;
    let seamFailed = false;
    try {
      if (afterReserved !== undefined) await afterReserved();
    } catch {
      seamFailed = true;
    }

    // Anchor errors escape the native-denial handler. Start the actual
    // guard call under BEGIN IMMEDIATE, then release the authority lock
    // before awaiting SDK work. The receiver snapshot remains locked.
    const dispatch = protocol.dispatch(db, ctx, () => {
      const reservation = readChain(db, ctx, admission.head);
      requireValue(reservation.state === 'RESERVED' &&
        reservation.claimMatches, 'Reservation no longer valid');
      try {
        requireValue(!seamFailed);
        fresh(ctx.owner, now);
        guard = createGuard({
          x402Client,
          grant: ctx.owner.grant,
          key: randomBytes(32),
          clock: () => {
            const time = now();
            requireValue(time < ctx.owner.ledgerPin.expiresAt);
            return time;
          }
        });
        return { promise: guard.createPaymentPayload(q, e) };
      } catch (error) {
        return { error };
      }
    });
    try {
      if (Object.hasOwn(dispatch, 'error')) {
        throw dispatch.error;
        }
      await dispatch.promise;
      const native = guard.inspect();
      calls = native.schemeCalls;
      requireValue(native.state === 'CREATED' && calls === 1);
      state = 'CREATED';
      reason = 'synthetic-no-payment';
    } catch {
      if (guard) {
        const native = guard.inspect();
        calls = native.schemeCalls;
        if (native.state === 'QUARANTINED' && calls === 0) {
          state = 'QUARANTINED';
          reason = 'native-denial';
        }
      } else {
        // No native guard was returned. Keep the reservation consumed.
        calls = 0;
        state = 'QUARANTINED';
        reason = 'pre-dispatch-denial';
      }
    }

    // Failure to persist a result must never reopen the reservation.
    // The caller must treat a thrown finalization error as uncertain.
    protocol.phase(ctx, 'dispatch', 'after-native');
    return Object.freeze(protocol.write(db, ctx, 'finalize', () => {
      const previous = readChain(db, ctx, admission.head);
      requireValue(previous.state === 'RESERVED');
      return append(db, ctx, previous,
        eventFor(ctx, state, reason, details, calls));
    }));
  } finally {
    try {
      close(ledger);
    } finally {
      try {
        close(db);
      } finally {
        ctx.key.fill(0);
      }
    }
  }
}
