// SPDX-License-Identifier: MIT
// experiments/confidential-treasury-settlement/treasury.mjs
import { createHash, createPublicKey, verify } from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import { isAbsolute } from 'node:path';
import { evidenceHash } from '../exact-evidence-log/evidence-log.mjs';

const J = JSON.stringify;
const PREFIX = 'PetitLapin/confidential-treasury/v1/';
const ASSET = 'SIM-USDC';
const NETWORK = 'synthetic-local';
const SPKI = '302a300506032b6570032100';

function check(ok, reason = 'rejected') {
  if (!ok) throw new Error(reason);
}
function bounded(s, limit) {
  check(typeof s === 'string' && s.length > 0 && s.length <= limit &&
    s.isWellFormed() && Buffer.byteLength(s) <= limit, 'wire bound');
}
function tuple(s, n, limit = 2048) {
  bounded(s, limit);
  const v = JSON.parse(s);
  check(Array.isArray(v) && v.length === n && J(v) === s, 'canonical tuple');
  return v;
}
function id(s) {
  check(typeof s === 'string' && s.length <= 64 && /^[A-Za-z0-9_-]+$/.test(s), 'identifier');
  return s;
}
function hex(s, n = 64) {
  check(typeof s === 'string' && s.length === n && /^[0-9a-f]+$/.test(s), 'hex');
  return s;
}
function positive(n) {
  check(Number.isSafeInteger(n) && n > 0, 'positive safe integer');
  return n;
}
function bytes(domain, value) {
  return Buffer.from(PREFIX + domain + '\0' + J(value), 'utf8');
}
function hash(domain, value) {
  return createHash('sha256').update(bytes(domain, value)).digest('hex');
}
function publicKey(raw) {
  return createPublicKey({ key: Buffer.from(SPKI + hex(raw), 'hex'), format: 'der', type: 'spki' });
}
function signed(wire, domain, length, key) {
  const [body, signature] = tuple(wire, 2);
  check(Array.isArray(body) && body.length === length, 'signed tuple');
  check(verify(null, bytes(domain, body), key, Buffer.from(hex(signature, 128), 'hex')), 'signature');
  return body;
}
function policy(wire) {
  const p = tuple(wire, 7, 8 * 1024 * 1024);
  const [treasury, name, budget, owner, buyer, provider, anchor] = p;
  id(treasury); id(name); positive(budget);
  bounded(anchor, 1048576);
  check(J(JSON.parse(anchor)) === anchor, 'anchor encoding');
  check(new Set([owner, buyer, provider]).size === 3, 'distinct authorities');
  const keys = [owner, buyer, provider].map(publicKey);
  return Object.freeze({ treasury, name, budget, anchor, keys,
    pin: hash('policy', p), work: hash('anchor', anchor) });
}

export function openTreasury(path, trustedPolicy, initialize = false) {
  check(typeof initialize === 'boolean', 'initialization mode');
  check(typeof path === 'string' && path.isWellFormed() && isAbsolute(path) && !path.includes('\0'), 'absolute database path');
  const p = policy(trustedPolicy);
  const [owner, buyer, provider] = p.keys;
  const db = new DatabaseSync(path);
  let closed = false;
  const get = (sql, ...args) => db.prepare(sql).get(...args);
  const run = (sql, ...args) => db.prepare(sql).run(...args);
  function live() { check(!closed, 'closed'); }
  function transaction(fn) {
    live();
    db.exec('BEGIN IMMEDIATE');
    try {
      const result = fn();
      db.exec('COMMIT');
      return result;
    } catch (error) {
      try { db.exec('ROLLBACK'); } catch {
        closed = true;
        try { db.close(); } catch {}
      }
      throw error;
    }
  }
  function config() {
    const c = get('SELECT pin, revoked FROM control WHERE singleton=1');
    check(c && c.pin === p.pin, 'database identity mismatch');
    check(c.revoked === 0 || c.revoked === 1, 'invalid revocation state');
    return c;
  }
  try {
    db.exec('PRAGMA busy_timeout=5000; PRAGMA synchronous=FULL;');
    const mode = get('PRAGMA journal_mode=WAL').journal_mode;
    check(mode === 'wal' && get('PRAGMA synchronous').synchronous === 2, 'durability unavailable');
    transaction(() => {
      const existing = get("SELECT count(*) AS n FROM sqlite_schema WHERE name NOT GLOB 'sqlite_*'").n;
      if (initialize) {
        check(existing === 0, 'database already initialized or nonempty');
        db.exec(`
          CREATE TABLE control(
            singleton INTEGER PRIMARY KEY CHECK(singleton=1),
            pin TEXT NOT NULL, revoked INTEGER NOT NULL CHECK(revoked IN (0,1))
          ) STRICT;
          CREATE TABLE jobs(
            oid TEXT PRIMARY KEY, mandate TEXT NOT NULL UNIQUE,
            payee TEXT NOT NULL, amount INTEGER NOT NULL CHECK(amount BETWEEN 1 AND 9007199254740991),
            expiry INTEGER NOT NULL CHECK(expiry BETWEEN 1 AND 9007199254740991),
            state TEXT NOT NULL CHECK(state IN ('reserved','accepted','pending','paid','failed','cancelled')),
            evidence TEXT UNIQUE, intent TEXT UNIQUE, receipt TEXT,
            CHECK((state='reserved' AND evidence IS NULL AND intent IS NULL AND receipt IS NULL)
              OR (state='accepted' AND evidence IS NOT NULL AND intent IS NULL AND receipt IS NULL)
              OR (state='pending' AND evidence IS NOT NULL AND intent IS NOT NULL AND receipt IS NULL)
              OR (state IN ('paid','failed') AND evidence IS NOT NULL AND intent IS NOT NULL AND receipt IS NOT NULL)
              OR (state='cancelled' AND intent IS NULL AND receipt IS NULL))
          ) STRICT;
        `);
        run('INSERT INTO control VALUES(1,?,0)', p.pin);
      } else {
        check(existing > 0, 'uninitialized database');
      }
      config();
      db.prepare('SELECT oid,mandate,payee,amount,expiry,state,evidence,intent,receipt FROM jobs LIMIT 0').all();
      totals();
    });
  } catch (error) {
    try { db.close(); } catch {}
    throw error;
  }

  function totals() {
    const row = get(`SELECT
      COALESCE(SUM(CASE WHEN state IN ('reserved','accepted','pending') THEN amount ELSE 0 END),0) AS reserved,
      COALESCE(SUM(CASE WHEN state='paid' THEN amount ELSE 0 END),0) AS spent FROM jobs`);
    const { reserved, spent } = row;
    check(Number.isSafeInteger(reserved) && Number.isSafeInteger(spent) &&
      reserved >= 0 && spent >= 0 && reserved <= p.budget - spent, 'budget invariant');
    return Object.freeze({ budget: p.budget, reserved, spent, available: p.budget - spent - reserved });
  }
  function job(oid) {
    const row = get('SELECT * FROM jobs WHERE oid=?', id(oid));
    check(row, 'unknown order');
    return Object.freeze({ ...row });
  }
  function active(c, expiry) {
    check(c.revoked === 0, 'revoked');
    check(positive(Date.now()) < expiry, 'expired');
  }
  function mandate(wire) {
    const body = signed(wire, 'mandate', 10, owner);
    const [treasury, name, pin, oid, payee, amount, asset, network, expiry, work] = body;
    check(treasury === p.treasury && name === p.name && pin === p.pin && work === p.work, 'policy binding');
    check(asset === ASSET && network === NETWORK, 'synthetic denomination');
    id(oid); id(payee); positive(amount); positive(expiry);
    check(amount <= p.budget, 'amount bound');
    return { oid, payee, amount, expiry, digest: hash('mandate-id', body) };
  }
  function reserve(wire) {
    live();
    const m = mandate(wire);
    return transaction(() => {
      const c = config();
      const old = get('SELECT mandate FROM jobs WHERE oid=?', m.oid);
      if (old) {
        check(old.mandate === m.digest, 'order conflict');
        return job(m.oid);
      }
      check(m.amount <= totals().available, 'budget exceeded');
      active(c, m.expiry);
      run("INSERT INTO jobs(oid,mandate,payee,amount,expiry,state) VALUES(?,?,?,?,?,'reserved')",
        m.oid, m.digest, m.payee, m.amount, m.expiry);
      return job(m.oid);
    });
  }
  function accept(mandateWire, bundle, acceptanceWire) {
    live();
    const m = mandate(mandateWire);
    const [digest, claimed] = signed(acceptanceWire, 'accept', 2, buyer);
    check(hex(digest) === m.digest, 'acceptance mandate');
    hex(claimed);
    const prior = job(m.oid);
    check(prior.mandate === m.digest && prior.state === 'reserved', 'not reserved');
    active(config(), prior.expiry);
    // No transaction or outstanding SQLite cursor during historical proof replay.
    const evidence = evidenceHash(bundle, p.anchor);
    check(evidence === claimed, 'acceptance evidence');
    return transaction(() => {
      const c = config();
      const current = job(m.oid);
      check(current.state === 'reserved' && current.mandate === m.digest &&
        current.payee === m.payee && current.amount === m.amount && current.expiry === m.expiry, 'reservation changed');
      check(!get('SELECT oid FROM jobs WHERE evidence=?', evidence), 'evidence already used');
      active(c, current.expiry);
      run("UPDATE jobs SET evidence=?,state='accepted' WHERE oid=?", evidence, m.oid);
      return job(m.oid);
    });
  }
  function prepare(oid) {
    id(oid);
    return transaction(() => {
      const c = config();
      const r = job(oid);
      check(r.state === 'accepted', 'not accepted');
      const intent = hash('intent', [p.pin, r.mandate, r.evidence, oid, r.payee, r.amount, ASSET, NETWORK]);
      active(c, r.expiry);
      run("UPDATE jobs SET intent=?,state='pending' WHERE oid=?", intent, oid);
      return job(oid);
    });
  }
  function reconcile(oid, wire) {
    live(); id(oid);
    const body = signed(wire, 'outcome', 6, provider);
    const [intent, payee, amount, asset, network, outcome] = body;
    hex(intent); id(payee); positive(amount);
    check(asset === ASSET && network === NETWORK && ['paid','failed','unknown'].includes(outcome), 'outcome');
    const receipt = hash('receipt', JSON.parse(wire));
    return transaction(() => {
      config();
      const r = job(oid);
      check(r.intent === intent && r.payee === payee && r.amount === amount, 'intent binding');
      if (r.state === 'paid' || r.state === 'failed') {
        check(r.receipt === receipt && r.state === outcome, 'final conflict');
        return r;
      }
      check(r.state === 'pending', 'not pending');
      if (outcome === 'unknown') return r;
      run('UPDATE jobs SET state=?,receipt=? WHERE oid=?', outcome, receipt, oid);
      return job(oid);
    });
  }
  function revoke(wire) {
    live();
    const [pin] = signed(wire, 'revoke', 1, owner);
    check(pin === p.pin, 'revocation policy');
    return transaction(() => {
      config();
      run('UPDATE control SET revoked=1 WHERE singleton=1');
      run("UPDATE jobs SET state='cancelled' WHERE state IN ('reserved','accepted')");
      return totals();
    });
  }
  function expire(oid) {
    id(oid);
    return transaction(() => {
      config();
      const r = job(oid);
      check(['reserved','accepted'].includes(r.state) && positive(Date.now()) >= r.expiry, 'not safely expirable');
      run("UPDATE jobs SET state='cancelled' WHERE oid=?", oid);
      return job(oid);
    });
  }
  return Object.freeze({
    pin: p.pin, work: p.work, reserve, accept, prepare, reconcile, revoke, expire,
    status(oid) { live(); return job(oid); },
    balance() { live(); return totals(); },
    close() { if (!closed) { db.close(); closed = true; } }
  });
}
