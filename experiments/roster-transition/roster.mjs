import { createHash, createPublicKey, sign, verify } from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import { isAbsolute } from 'node:path';

const MAX_HISTORY = 256;
const MAX_BYTES = 1024 * 1024;
const MAX_GENERATION = 1000000;
const MAX_HEIGHT = 1000000;
const PREFIX = 'PetitLapin/roster/v1/';
const encode = JSON.stringify;

function check(ok, reason = 'invalid roster input') {
  if (!ok) throw new Error(reason);
}

function parse(text, limit = MAX_BYTES) {
  check(typeof text === 'string' && text.length <= limit && Buffer.byteLength(text) <= limit);
  const value = JSON.parse(text);
  check(encode(value) === text, 'noncanonical JSON');
  return value;
}

function tuple(value, length) {
  check(Array.isArray(value) && value.length === length);
}

function hex(value, bytes = 32) {
  check(typeof value === 'string' && value.length === bytes * 2 && /^[0-9a-f]+$/.test(value));
  return value;
}

function number(value, max) {
  check(Number.isSafeInteger(value) && value >= 0 && value <= max);
}

function message(domain, value) {
  return Buffer.from(PREFIX + domain + '\0' + encode(value), 'utf8');
}

function hash(domain, value) {
  return createHash('sha256').update(message(domain, value)).digest('hex');
}

// Raw 32-byte Ed25519 public keys are also their own voter IDs.
const SPKI = Buffer.from('302a300506032b6570032100', 'hex');
function publicKey(id) {
  const raw = Buffer.from(hex(id), 'hex');
  const key = createPublicKey({ key: Buffer.concat([SPKI, raw]), format: 'der', type: 'spki' });
  check(key.asymmetricKeyType === 'ed25519', 'invalid key type');
  // SPKI import checks the container. It does not establish point validity,
  // canonical point encoding, subgroup membership or independent custody.
  return key;
}

// A trusted enrollment authority supplies exact IDs of properly generated keys.
// This model deliberately delegates point validation to that trust boundary.
function enrollment(ids) {
  check(Array.isArray(ids) && ids.length >= 4 && ids.length <= 4 * (MAX_HISTORY + 1), 'enrollment bound');
  const allowed = new Set();
  for (const id of ids) {
    publicKey(id);
    check(!allowed.has(id), 'duplicate enrollment');
    allowed.add(id);
  }
  return allowed;
}

export function keyId(privateKey) {
  check(privateKey?.type === 'private' && privateKey.asymmetricKeyType === 'ed25519');
  const der = createPublicKey(privateKey).export({ format: 'der', type: 'spki' });
  check(der.length === SPKI.length + 32 && der.subarray(0, SPKI.length).equals(SPKI));
  return der.subarray(SPKI.length).toString('hex');
}

function roster(ids, allowed) {
  tuple(ids, 4);
  for (let i = 0; i < 4; i++) {
    hex(ids[i]);
    check(allowed.has(ids[i]), 'unenrolled voter');
    check(i === 0 || ids[i - 1] < ids[i], 'roster must be unique and sorted');
  }
  return ids;
}

// Genesis is externally trusted [initialDigest, sortedPublicKeys].
function initial(genesis, allowed) {
  const g = parse(genesis, 1024);
  tuple(g, 2);
  return { head: hash('genesis', g), generation: 0, height: 0, digest: hex(g[0]), keys: roster(g[1], allowed) };
}

export function genesisHead(genesis, enrolledIds) {
  return initial(genesis, enrollment(enrolledIds)).head;
}

// Proposal = [kind, parentHead, outputGeneration, outputHeight, digest, outputKeys].
function transition(parent, p, allowed) {
  tuple(p, 6);
  const [kind, previous, generation, height, digest, keys] = p;
  check(previous === parent.head, 'wrong parent');
  number(generation, MAX_GENERATION);
  number(height, MAX_HEIGHT);
  hex(digest);
  roster(keys, allowed);
  if (kind === 'append') {
    check(generation === parent.generation && height === parent.height + 1, 'bad append version');
    check(encode(keys) === encode(parent.keys), 'append changed roster');
  } else {
    check(kind === 'rotate', 'unknown operation');
    check(generation === parent.generation + 1 && height === parent.height, 'bad rotation version');
    check(digest === parent.digest, 'rotation changed digest');
    check(keys.every(id => !parent.keys.includes(id)), 'overlapping rosters');
  }
  return { head: hash('head', p), generation, height, digest, keys };
}

function quorum(role, p, votes, keys) {
  check(Array.isArray(votes) && votes.length >= 3 && votes.length <= 4, 'threshold');
  const data = message(role, p);
  let last = '';
  for (const vote of votes) {
    tuple(vote, 2);
    const [id, signature] = vote;
    hex(id);
    hex(signature, 64);
    check(id > last && keys.includes(id), 'duplicate, unordered or unauthorized voter');
    check(verify(null, data, publicKey(id), Buffer.from(signature, 'hex')), 'bad signature');
    last = id;
  }
}

function apply(parent, certificate, allowed) {
  tuple(certificate, 3);
  const [p, oldVotes, newVotes] = certificate;
  const next = transition(parent, p, allowed);
  quorum('old', p, oldVotes, parent.keys);
  if (p[0] === 'rotate') quorum('new', p, newVotes, next.keys);
  else tuple(newVotes, 0);
  return next;
}

function replay(genesis, history, expectedHead, allowed) {
  hex(expectedHead);
  let state = initial(genesis, allowed);
  const entries = parse(history);
  check(Array.isArray(entries) && entries.length <= MAX_HISTORY, 'history bound');
  for (const entry of entries) state = apply(state, entry, allowed);
  check(state.head === expectedHead, 'checkpoint mismatch');
  return { state, entries };
}

export function inspect(genesis, history, expectedHead, enrolledIds) {
  return replay(genesis, history, expectedHead, enrollment(enrolledIds)).state;
}

// Validate a single successor against the independently pinned current history.
export function extend(genesis, history, expectedHead, certificate, enrolledIds) {
  const allowed = enrollment(enrolledIds);
  const { state, entries } = replay(genesis, history, expectedHead, allowed);
  check(entries.length < MAX_HISTORY, 'history full');
  const entry = parse(certificate, 4096);
  const next = apply(state, entry, allowed);
  entries.push(entry);
  const updated = encode(entries);
  check(Buffer.byteLength(updated) <= MAX_BYTES, 'history full');
  return { history: updated, state: next };
}

function candidate(genesis, history, expectedHead, proposal, allowed) {
  const { state, entries } = replay(genesis, history, expectedHead, allowed);
  check(entries.length < MAX_HISTORY, 'history full');
  const p = parse(proposal, 1024);
  const next = transition(state, p, allowed);
  return { state, p, next };
}

function vote(key, role, p) {
  return [keyId(key), sign(null, message(role, p), key).toString('hex')];
}

// New votes prove possession only. They confer no authority over the parent.
export function proveNew(key, genesis, history, expectedHead, proposal, enrolledIds) {
  const { p, next } = candidate(genesis, history, expectedHead, proposal, enrollment(enrolledIds));
  check(p[0] === 'rotate' && next.keys.includes(keyId(key)), 'not a new voter');
  return encode(vote(key, 'new', p));
}

// Each honest old voter must use one durable database across all calls/restarts.
export class Voter {
  #db;
  #key;
  #id;
  #genesis;
  #allowed;
  constructor(filename, privateKey, trustedGenesis, enrolledIds) {
    check(typeof filename === 'string' && isAbsolute(filename) && !filename.includes('\0') && !/^file:/i.test(filename), 'absolute local database path required');
    this.#allowed = enrollment(enrolledIds);
    const root = initial(trustedGenesis, this.#allowed);
    this.#genesis = trustedGenesis;
    this.#id = keyId(privateKey);
    check(this.#allowed.has(this.#id), 'unenrolled signer');
    this.#key = privateKey;
    this.#db = new DatabaseSync(filename);
    try {
      this.#db.exec('PRAGMA busy_timeout=5000; PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;');
      check(this.#db.prepare('PRAGMA journal_mode').get().journal_mode === 'wal', 'WAL unavailable');
      check(this.#db.prepare('PRAGMA synchronous').get().synchronous === 2, 'FULL unavailable');
      this.#db.exec(`CREATE TABLE IF NOT EXISTS votes (
        voter TEXT NOT NULL, parent TEXT NOT NULL, generation INTEGER NOT NULL,
        height INTEGER NOT NULL, proposal TEXT NOT NULL,
        PRIMARY KEY(voter, parent, generation, height)
      ) STRICT`);
      this.#db.exec(`CREATE TABLE IF NOT EXISTS identity (
        singleton INTEGER PRIMARY KEY CHECK(singleton = 1),
        voter TEXT NOT NULL, genesis TEXT NOT NULL
      ) STRICT`);
      this.#db.exec('BEGIN IMMEDIATE');
      try {
        const pin = this.#db.prepare('SELECT voter, genesis FROM identity WHERE singleton=1').get();
        if (pin) {
          check(pin.voter === this.#id && pin.genesis === root.head, 'database identity mismatch');
        } else {
          check(!this.#db.prepare('SELECT 1 FROM votes LIMIT 1').get(), 'unbound legacy votes');
          this.#db.prepare('INSERT INTO identity VALUES (1, ?, ?)').run(this.#id, root.head);
        }
        this.#db.exec('COMMIT');
      } catch (error) {
        if (this.#db.isTransaction) this.#db.exec('ROLLBACK');
        throw error;
      }
    } catch (error) {
      this.#db.close();
      throw error;
    }
  }

  signOld(genesis, history, expectedHead, proposal) {
    check(genesis === this.#genesis, 'untrusted genesis');
    const { state, p } = candidate(genesis, history, expectedHead, proposal, this.#allowed);
    check(state.keys.includes(this.#id), 'not an old voter');
    const slot = [this.#id, state.head, state.generation, state.height];
    const db = this.#db;
    db.exec('BEGIN IMMEDIATE');
    try {
      db.prepare(`INSERT INTO votes VALUES (?, ?, ?, ?, ?)
        ON CONFLICT(voter, parent, generation, height) DO NOTHING`).run(...slot, proposal);
      const row = db.prepare(`SELECT proposal FROM votes
        WHERE voter=? AND parent=? AND generation=? AND height=?`).get(...slot);
      check(row?.proposal === proposal, 'conflicting old vote');
      db.exec('COMMIT');
    } catch (error) {
      if (db.isTransaction) db.exec('ROLLBACK');
      throw error;
    }
    // A crash here leaves a committed lock. Exact retries can sign again.
    return encode(vote(this.#key, 'old', p));
  }

  close() { this.#db.close(); }
}
