// SPDX-License-Identifier: MIT
// experiments/confidential-treasury-settlement/treasury.test.mjs
import test, { before } from 'node:test';
import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { tmpdir } from 'node:os';
import { runAudit, serializeAudit } from '../portable-work-audit/relay.mjs';
import { evidenceHash } from '../exact-evidence-log/evidence-log.mjs';
import { openTreasury } from './treasury.mjs';

const J = JSON.stringify;
const PREFIX = 'PetitLapin/confidential-treasury/v1/';
const bytes = (d, v) => Buffer.from(PREFIX + d + '\0' + J(v));
const H = (d, v) => createHash('sha256').update(bytes(d, v)).digest('hex');
const key = () => generateKeyPairSync('ed25519');
const raw = k => k.publicKey.export({ format: 'der', type: 'spki' }).subarray(-32).toString('hex');
const signed = (k, d, v) => J([v, sign(null, bytes(d, v), k.privateKey).toString('hex')]);
const other = h => (h[0] === '0' ? '1' : '0') + h.slice(1);
const MAX = Number.MAX_SAFE_INTEGER;
let docs, leaf;

before(async () => {
  // Exactly one real encrypted-work fixture for this entire file.
  const { bundle, anchor } = await runAudit();
  docs = serializeAudit(bundle, anchor);
  leaf = evidenceHash(docs.bundle, docs.anchor);
});

function setup(t, budget = 100) {
  const dir = mkdtempSync(join(tmpdir(), 'lapin-treasury-'));
  const path = join(dir, 'ledger.sqlite');
  const handles = [];
  t.after(() => {
    for (const db of handles) db.close();
    rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  });
  const owner = key(), buyer = key(), provider = key(), outsider = key();
  const policy = ['treasury1', 'policy1', budget, raw(owner), raw(buyer), raw(provider), docs.anchor];
  const pin = H('policy', policy), work = H('anchor', docs.anchor);
  function open(wire = J(policy), initialize = false) {
    const db = openTreasury(path, wire, initialize);
    handles.push(db);
    return db;
  }
  const db = open(J(policy), true);
  assert.equal(db.pin, pin);
  assert.equal(db.work, work);
  const body = (oid, amount = 60, expiry = MAX) =>
    ['treasury1', 'policy1', pin, oid, 'merchant1', amount, 'SIM-USDC', 'synthetic-local', expiry, work];
  const mandate = (b, k = owner) => signed(k, 'mandate', b);
  const digest = b => H('mandate-id', b);
  const acceptance = (b, h = leaf, k = buyer) => signed(k, 'accept', [digest(b), h]);
  const outcome = (r, result, k = provider) => signed(k, 'outcome',
    [r.intent, r.payee, r.amount, 'SIM-USDC', 'synthetic-local', result]);
  const revoke = (k = owner) => signed(k, 'revoke', [pin]);
  function accepted(b) {
    db.reserve(mandate(b));
    return db.accept(mandate(b), docs.bundle, acceptance(b));
  }
  return { db, open, path, owner, buyer, provider, outsider, policy, pin, work, body, mandate,
    digest, acceptance, outcome, revoke, accepted };
}
function balance(db, reserved, spent, budget = 100) {
  assert.deepEqual(db.balance(), { budget, reserved, spent, available: budget - spent - reserved });
  assert.ok(BigInt(reserved) + BigInt(spent) <= BigInt(budget));
}

test('recovery never silently initializes an empty ledger', t => {
  const { db, open, path, policy, mandate, body } = setup(t);
  db.reserve(mandate(body('a')));
  assert.throws(() => open(J(policy), true), /already initialized/);
  balance(db, 60, 0);
  const missing = path + '.missing';
  assert.throws(() => openTreasury(missing, J(policy)), /uninitialized database/);
  const empty = new DatabaseSync(missing);
  try {
    assert.equal(empty.prepare("SELECT count(*) AS n FROM sqlite_schema WHERE name NOT GLOB 'sqlite_*'").get().n, 0);
    empty.exec('CREATE TABLE sqliteXunrelated(x INTEGER)');
  } finally { empty.close(); }
  assert.throws(() => openTreasury(missing, J(policy), true), /nonempty/);
  assert.throws(() => open(J(policy), 'false'), /initialization mode/);
  balance(open(), 60, 0);
});

test('independent connections share reservations, conflicts and durable configuration', t => {
  const { db, open, body, mandate, policy, outsider } = setup(t);
  const second = open();
  const a = mandate(body('a'));
  const first = db.reserve(a);
  assert.deepEqual(second.reserve(a), first);
  assert.throws(() => second.reserve(mandate(body('a', 59))), /order conflict/);
  assert.throws(() => second.reserve(mandate(body('b', 41))), /budget exceeded/);
  assert.throws(() => db.status('b'), /unknown order/);
  second.reserve(mandate(body('b', 40)));
  balance(db, 100, 0);
  db.close(); db.close();
  second.close();
  assert.throws(() => db.balance(), /closed/);
  for (const [i, value] of [[0, 'other'], [1, 'changed'], [2, 101], [3, raw(outsider)],
    [4, raw(outsider)], [5, raw(outsider)], [6, '[]']]) {
    const changed = policy.slice(); changed[i] = value;
    assert.throws(() => open(J(changed)), /identity mismatch/);
  }
  const reopened = open();
  balance(reopened, 100, 0);
  assert.deepEqual(reopened.reserve(a), first);
});

test('strict wires, authority separation, denomination, anchor and expiry', t => {
  const { db, open, policy, body, mandate, outsider, buyer, work, pin } = setup(t);
  const a = body('a');
  for (const [i, value] of [[0, 'wrong'], [1, 'wrong'], [2, other(pin)], [3, ''],
    [3, 'x'.repeat(65)], [4, 'bad payee'], [5, 0], [5, -1], [5, 1.5], [5, MAX + 1],
    [5, 101], [6, 'USDC'], [7, 'mainnet'], [8, 1], [8, 0], [9, other(work)]]) {
    const bad = a.slice(); bad[i] = value;
    assert.throws(() => db.reserve(mandate(bad)));
  }
  const wire = mandate(a);
  for (const bad of [mandate(a, outsider), mandate(a, buyer), wire + '\n', ' ' + wire,
    wire.replace(',60,', ',6e1,'), J([a, '00'.repeat(64), 1]), J({ a }),
    new String(wire), 'x'.repeat(2049), '\ud800', null, undefined, {}, [],
    J([a, '00'.repeat(64)]), J([a, 'gg'.repeat(64)]), signed(outsider, 'accept', a)]) {
    assert.throws(() => db.reserve(bad));
  }
  assert.throws(() => db.reserve(wire.replace(',60,', ',6e1,')), /canonical tuple/);
  assert.throws(() => db.reserve(new String(wire)), /wire bound/);
  assert.throws(() => db.reserve(J([a, 'gg'.repeat(64)])), /hex/);
  assert.throws(() => db.reserve(J([a, '00'.repeat(64)])), /signature/);
  assert.throws(() => db.reserve(mandate(body('expired', 1, 1))), /expired/);
  const duplicate = policy.slice(); duplicate[4] = duplicate[3];
  assert.throws(() => open(J(duplicate)), /distinct/);
  assert.throws(() => open(' ' + J(policy)), /canonical/);
  const malformed = policy.slice(); malformed[6] += '\n';
  assert.throws(() => open(J(malformed)), /anchor encoding/);
  balance(db, 0, 0);
});

test('real audit admission rejects substituted evidence and consumes each digest once', t => {
  const { db, open, body, mandate, acceptance, outsider, owner, digest } = setup(t);
  const a = body('a', 40), b = body('b', 40);
  const wa = mandate(a), wb = mandate(b);
  db.reserve(wa); db.reserve(wb);
  assert.throws(() => db.prepare('a'), /not accepted/);
  assert.throws(() => db.accept(wa, docs.bundle, acceptance(a, leaf, outsider)), /signature/);
  assert.throws(() => db.accept(wa, docs.bundle, acceptance(a, leaf, owner)), /signature/);
  assert.throws(() => db.accept(wa, docs.bundle, acceptance(b)), /acceptance mandate/);
  assert.throws(() => db.accept(wa, leaf, acceptance(a)), /Evidence log rejected/);
  for (const invalid of [new String(docs.bundle), Buffer.from(docs.bundle), null, {},
    'x'.repeat(1048577), '\ud800']) {
    assert.throws(() => db.accept(wa, invalid, acceptance(a)), /Evidence log rejected/);
  }
  assert.throws(() => db.accept(wa, docs.bundle + '\n', acceptance(a)), /Evidence log rejected/);
  const damaged = JSON.parse(docs.bundle);
  const first = Object.keys(damaged)[0];
  damaged[first] = null;
  assert.throws(() => db.accept(wa, J(damaged), acceptance(a)), /Evidence log rejected/);
  assert.throws(() => db.accept(wa, docs.bundle, acceptance(a, other(leaf))), /acceptance evidence/);
  assert.equal(db.status('a').state, 'reserved');
  balance(db, 80, 0);
  const result = db.accept(wa, docs.bundle, acceptance(a));
  assert.equal(result.evidence, leaf);
  assert.equal(result.mandate, digest(a));
  assert.equal(result.state, 'accepted');
  assert.throws(() => db.accept(wa, docs.bundle, acceptance(a)), /not reserved/);
  const second = open();
  assert.throws(() => second.accept(wb, docs.bundle, acceptance(b)), /evidence already used/);
  assert.equal(second.status('b').state, 'reserved');
  balance(second, 80, 0);
});

test('unknown remains locked across reopen and revocation, signed confirmation spends once', t => {
  const { db, open, body, accepted, outcome, mandate, digest, pin, revoke, outsider, provider } = setup(t);
  const a = body('a');
  accepted(a);
  const r = db.prepare('a');
  assert.equal(r.intent, H('intent', [pin, digest(a), leaf, 'a', 'merchant1', 60, 'SIM-USDC', 'synthetic-local']));
  assert.throws(() => db.prepare('a'), /not accepted/);
  assert.throws(() => db.reconcile('a', 'timeout'));
  assert.throws(() => db.reconcile('a', outcome(r, 'paid', outsider)), /signature/);
  for (const [i, value] of [[0, other(r.intent)], [1, 'another'], [2, 61], [3, 'USDC'],
    [4, 'real'], [5, 'timeout']]) {
    const bad = JSON.parse(outcome(r, 'paid'))[0]; bad[i] = value;
    assert.throws(() => db.reconcile('a', signed(provider, 'outcome', bad)));
  }
  const unknown = outcome(r, 'unknown');
  assert.deepEqual(db.reconcile('a', unknown), r);
  db.close();
  const second = open();
  assert.deepEqual(second.status('a'), r);
  assert.deepEqual(second.reconcile('a', unknown), r);
  assert.throws(() => second.reserve(mandate(body('b', 41))), /budget exceeded/);
  second.reserve(mandate(body('b', 40)));
  assert.throws(() => second.reconcile('b', outcome(r, 'paid')), /intent binding/);
  assert.throws(() => second.revoke(revoke(outsider)), /signature/);
  second.revoke(revoke()); second.revoke(revoke());
  assert.equal(second.status('b').state, 'cancelled');
  assert.throws(() => second.reserve(mandate(body('c', 1))), /revoked/);
  assert.throws(() => second.expire('a'), /not safely expirable/);
  balance(second, 60, 0);
  const paid = outcome(r, 'paid');
  const final = second.reconcile('a', paid);
  assert.equal(final.state, 'paid');
  assert.equal(final.receipt, H('receipt', JSON.parse(paid)));
  assert.deepEqual(second.reconcile('a', paid), final);
  assert.deepEqual(second.reserve(mandate(a)), final);
  assert.throws(() => second.reconcile('a', outcome(r, 'failed')), /final conflict/);
  assert.throws(() => second.reconcile('a', unknown), /final conflict/);
  assert.throws(() => second.prepare('a'), /not accepted/);
  balance(second, 0, 60);
  const third = open();
  assert.deepEqual(third.reconcile('a', paid), final);
  assert.throws(() => third.reserve(mandate(body('d', 1))), /revoked/);
  balance(third, 0, 60);
});

test('expiry before intent releases only safe reservations, after intent permits definitive failure', t => {
  t.mock.timers.enable({ apis: ['Date'], now: 1000 });
  const { db, open, body, mandate, accepted, outcome, acceptance } = setup(t);
  const a = body('a', 60, 2000), b = body('b', 40, 2000);
  accepted(a);
  db.reserve(mandate(b));
  const r = db.prepare('a');
  assert.throws(() => db.expire('b'), /not safely expirable/);
  t.mock.timers.setTime(2000);
  assert.throws(() => db.reserve(mandate(body('c', 1, 2000))), /budget exceeded/);
  assert.throws(() => db.accept(mandate(b), docs.bundle, acceptance(b)), /expired/);
  assert.equal(db.expire('b').state, 'cancelled');
  assert.throws(() => db.expire('a'), /not safely expirable/);
  assert.throws(() => db.reserve(mandate(body('c', 1, 2000))), /expired/);
  balance(db, 60, 0);
  const failed = outcome(r, 'failed');
  const final = db.reconcile('a', failed);
  assert.equal(final.state, 'failed');
  balance(db, 0, 0);
  db.close();
  const second = open();
  assert.deepEqual(second.reconcile('a', failed), final);
  assert.deepEqual(second.reserve(mandate(a)), final);
  assert.throws(() => second.prepare('a'), /not accepted/);
  assert.throws(() => second.reconcile('a', outcome(r, 'paid')), /final conflict/);
  const c = body('c', 100, 3000);
  second.reserve(mandate(c));
  assert.throws(() => second.accept(mandate(c), docs.bundle, acceptance(c)), /evidence already used/);
  balance(second, 100, 0);
});

test('expiry between preliminary admission and the locked recheck rejects acceptance', t => {
  const { db, body, mandate, acceptance } = setup(t);
  const a = body('a', 60, MAX);
  const wire = mandate(a), approval = acceptance(a);
  db.reserve(wire);
  let calls = 0;
  t.mock.method(Date, 'now', () => ++calls === 1 ? MAX - 1 : MAX);
  assert.throws(() => db.accept(wire, docs.bundle, approval), /expired/);
  assert.ok(calls >= 2);
  assert.equal(db.status('a').state, 'reserved');
  assert.equal(db.status('a').evidence, null);
  balance(db, 60, 0);
});

test('accepted work cannot acquire an intent after expiry', t => {
  t.mock.timers.enable({ apis: ['Date'], now: 1000 });
  const { db, body, accepted } = setup(t);
  accepted(body('a', 100, 2000));
  t.mock.timers.setTime(2000);
  assert.throws(() => db.prepare('a'), /expired/);
  balance(db, 100, 0);
  assert.equal(db.expire('a').state, 'cancelled');
  assert.throws(() => db.prepare('a'), /not accepted/);
  balance(db, 0, 0);
});

test('expired accepted evidence remains consumed after cancellation and reopen', t => {
  t.mock.timers.enable({ apis: ['Date'], now: 1000 });
  const { db, open, body, accepted, mandate, acceptance } = setup(t);
  accepted(body('a', 60, 2000));
  t.mock.timers.setTime(2000);
  assert.equal(db.expire('a').evidence, leaf);
  db.close();
  const second = open();
  const b = body('b', 100, 3000);
  second.reserve(mandate(b));
  assert.throws(() => second.accept(mandate(b), docs.bundle, acceptance(b)), /evidence already used/);
  assert.equal(second.status('b').state, 'reserved');
  balance(second, 100, 0);
});

test('owner revocation cancels accepted work across connections before preparation', t => {
  const { db, open, body, accepted, revoke, mandate } = setup(t);
  const a = body('a', 100);
  accepted(a);
  const second = open();
  second.revoke(revoke());
  assert.throws(() => db.prepare('a'), /not accepted/);
  assert.equal(db.reserve(mandate(a)).state, 'cancelled');
  assert.equal(db.status('a').evidence, leaf);
  balance(db, 0, 0);
});

test('an injected write failure rolls back revocation and cancellation together', t => {
  const { db, path, open, body, mandate, revoke } = setup(t);
  db.reserve(mandate(body('a')));
  const fault = new DatabaseSync(path);
  try {
    fault.exec(`CREATE TRIGGER reject_cancel BEFORE UPDATE OF state ON jobs
      WHEN NEW.state='cancelled' BEGIN SELECT RAISE(ABORT,'injected cancellation failure'); END`);
    assert.throws(() => db.revoke(revoke()), /injected cancellation failure/);
    assert.equal(db.status('a').state, 'reserved');
    balance(db, 60, 0);
    fault.exec('DROP TRIGGER reject_cancel');
  } finally { fault.close(); }
  const second = open();
  second.reserve(mandate(body('b', 40)));
  balance(second, 100, 0);
  second.revoke(revoke());
  balance(db, 0, 0);
});

test('safe-integer boundary conserves gross budget across spending and reservation', t => {
  const { db, open, body, accepted, mandate, outcome } = setup(t, MAX);
  const second = open();
  accepted(body('large', MAX - 1));
  const r = db.prepare('large');
  assert.throws(() => second.reserve(mandate(body('over', 2))), /budget exceeded/);
  second.reserve(mandate(body('last', 1)));
  balance(db, MAX, 0, MAX);
  second.reconcile('large', outcome(r, 'paid'));
  balance(db, 1, MAX - 1, MAX);
  assert.throws(() => db.reserve(mandate(body('over', 1))), /budget exceeded/);
  assert.throws(() => db.reserve(mandate(body('unsafe', MAX + 1))), /safe integer/);
  balance(second, 1, MAX - 1, MAX);
});
