import { createHash, createPublicKey, sign, verify } from 'node:crypto';
import { openSync, closeSync } from 'node:fs';
import { DatabaseSync } from 'node:sqlite';

const HEX = /^[0-9a-f]{64}$/;
const SIG = /^[0-9a-f]{128}$/;
const ID = /^[A-Za-z0-9_-]{1,96}$/;
const SPKI = '302a300506032b6570032100';
const fields = ['config','deployment','workId','epoch','previous','commitment','ciphertext','evidence'];

function check(ok, message) {
  if (!ok) throw new Error(message);
}

function exact(x, names) {
  check(x && typeof x === 'object' && Object.getPrototypeOf(x) === Object.prototype &&
    Reflect.ownKeys(x).length === names.length && names.every(k => {
      const d = Object.getOwnPropertyDescriptor(x, k);
      return d && d.enumerable && 'value' in d;
    }), 'invalid object shape');
}

function matches(x, re) {
  return typeof x === 'string' && re.test(x);
}

function encode(domain, values) {
  return Buffer.from(JSON.stringify([domain, ...values]), 'utf8');
}

export function sha256(bytes) {
  return createHash('sha256').update(bytes).digest('hex');
}

export function publicHex(key) {
  const pub = key.type === 'private' ? createPublicKey(key) : key;
  check(pub.type === 'public' && pub.asymmetricKeyType === 'ed25519', 'expected Ed25519');
  return pub.export({ type: 'spki', format: 'der' }).toString('hex');
}

function parseKey(hex) {
  check(typeof hex === 'string' && hex.startsWith(SPKI) && HEX.test(hex.slice(SPKI.length)), 'invalid SPKI');
  const key = createPublicKey({ key: Buffer.from(hex, 'hex'), type: 'spki', format: 'der' });
  check(publicHex(key) === hex, 'noncanonical SPKI');
  return key;
}

function signer(key, expected) {
  check(key?.type === 'private' && publicHex(key) === expected, 'wrong signer');
}

function valid(key, bytes, signature) {
  return matches(signature, SIG) && verify(null, bytes, key, Buffer.from(signature, 'hex'));
}

// The caller supplies authenticated pins independently of any received history.
export function committee(pins) {
  exact(pins, ['deployment','workId','owner','seed','genesis','voters']);
  const { deployment, workId, owner, seed, genesis, voters } = pins;
  check(matches(deployment, ID) && matches(workId, ID), 'invalid identity');
  check(matches(seed, HEX) && matches(genesis, HEX), 'invalid seed or genesis');
  check(Array.isArray(voters) && voters.length === 4, 'need four voters');
  const ownerKey = parseKey(owner);
  const members = new Map();
  const keys = new Set([owner]);
  for (const v of voters) {
    exact(v, ['id','key']);
    const { id, key } = v;
    check(matches(id, ID) && !members.has(id), 'duplicate or invalid voter');
    check(!keys.has(key), 'duplicate key or owner as voter');
    members.set(id, { hex: key, pub: parseKey(key) });
    keys.add(key);
  }
  const roster = [...members.keys()].sort().map(id => [id, members.get(id).hex]);
  const config = sha256(encode('epoch/config/v1', [deployment, workId, owner, seed, genesis, roster, 3]));

  function header(p) {
    exact(p, fields);
    check(p.config === config && p.deployment === deployment && p.workId === workId, 'wrong configuration or work');
    check(Number.isSafeInteger(p.epoch) && p.epoch > 0, 'invalid epoch');
    for (const k of ['previous','commitment','ciphertext','evidence']) {
      check(matches(p[k], HEX), 'invalid digest');
    }
    check(p.commitment === seed, 'wrong work commitment');
    return encode('epoch/header/v1', fields.map(k => p[k]));
  }

  function digest(p) {
    return sha256(header(p));
  }

  function authorized(a) {
    exact(a, ['proposal','ownerSignature']);
    const h = digest(a.proposal);
    check(valid(ownerKey, encode('epoch/owner/v1', [h]), a.ownerSignature), 'invalid owner signature');
    return h;
  }

  function voteBytes(id, h) {
    return encode('epoch/vote/v1', [config, id, h]);
  }

  function verifyCertificate(cert) {
    exact(cert, ['authorization','votes']);
    const h = authorized(cert.authorization);
    check(Array.isArray(cert.votes) && cert.votes.length === 3, 'need exactly three votes');
    const seen = new Set();
    for (const v of cert.votes) {
      exact(v, ['id','signature']);
      const member = members.get(v.id);
      check(member && !seen.has(v.id), 'unknown or duplicate voter');
      check(valid(member.pub, voteBytes(v.id, h), v.signature), 'invalid vote');
      seen.add(v.id);
    }
    return h;
  }

  function next(p, tip) {
    check(p.epoch === tip.epoch + 1 && p.previous === tip.digest, 'skipped epoch or wrong predecessor');
  }

  // The external expectation fixes the exact candidate tip. A replica also
  // requires its independently persisted checkpoint within the same chain.
  function anchoredHistory(chain, expected, anchor) {
    exact(expected, ['epoch','digest']);
    check(Array.isArray(chain) && Number.isSafeInteger(expected.epoch) && expected.epoch >= 0 &&
      matches(expected.digest, HEX), 'invalid checkpoint');
    let tip = { epoch: 0, digest: genesis };
    let included = anchor.epoch === 0 && anchor.digest === genesis;
    for (const cert of chain) {
      const h = verifyCertificate(cert);
      const p = cert.authorization.proposal;
      next(p, tip);
      tip = { epoch: p.epoch, digest: h };
      if (tip.epoch === anchor.epoch) included = tip.digest === anchor.digest;
    }
    check(tip.epoch === expected.epoch && tip.digest === expected.digest, 'stale or mismatched checkpoint');
    check(included, 'history omits or conflicts with durable high-water checkpoint');
    return tip;
  }

  function history(chain, expected) {
    return anchoredHistory(chain, expected, { epoch: 0, digest: genesis });
  }

  function authorize(privateKey, tip, ciphertext, evidence) {
    signer(privateKey, owner);
    exact(tip, ['epoch','digest']);
    check(Number.isSafeInteger(tip.epoch) && tip.epoch >= 0, 'invalid predecessor epoch');
    const proposal = { config, deployment, workId, epoch: tip.epoch + 1,
      previous: tip.digest, commitment: seed, ciphertext, evidence };
    const h = digest(proposal);
    return { proposal, ownerSignature: sign(null, encode('epoch/owner/v1', [h]), privateKey).toString('hex') };
  }

  function replica(path, id, privateKey, mode) {
    const member = members.get(id);
    check(member, 'unknown validator');
    signer(privateKey, member.hex);
    check(mode === 'init' || mode === 'reopen', 'explicit init or reopen required');
    check(typeof path === 'string' && path.length > 0 && path !== ':memory:' && !/^file:/i.test(path), 'need local file path');
    // Exclusive creation guards against accidental reuse only. The preliminary
    // open and SQLite open are separate operations. Require a trusted, stable
    // local directory and pathname throughout the database lifetime.
    closeSync(openSync(path, mode === 'init' ? 'wx' : 'r+', 0o600));
    const db = new DatabaseSync(path);
    let closed = false;

    function readHighWater() {
      const row = db.prepare('SELECT epoch,digest FROM high_water WHERE singleton=1').get();
      check(row && Number.isSafeInteger(row.epoch) && row.epoch >= 0 &&
        matches(row.digest, HEX) && (row.epoch !== 0 || row.digest === genesis),
        'invalid durable high-water checkpoint');
      return { epoch: row.epoch, digest: row.digest };
    }

    // Called only under BEGIN IMMEDIATE. Never use a checkpoint cached at open.
    function advance(chain, expected) {
      const anchor = readHighWater();
      const tip = anchoredHistory(chain, expected, anchor);
      if (tip.epoch > anchor.epoch) {
        const result = db.prepare(
          'UPDATE high_water SET epoch=?,digest=? WHERE singleton=1 AND epoch=? AND digest=?'
        ).run(tip.epoch, tip.digest, anchor.epoch, anchor.digest);
        check(result.changes === 1, 'high-water update failed');
      }
      return tip;
    }

    function transaction(fn) {
      db.exec('BEGIN IMMEDIATE');
      try {
        const out = fn();
        db.exec('COMMIT');
        return out;
      } catch (err) {
        try { db.exec('ROLLBACK'); } catch { closed = true; db.close(); }
        throw err;
      }
    }
    try {
      db.exec('PRAGMA busy_timeout=10000; PRAGMA synchronous=FULL;');
      check(db.prepare('PRAGMA synchronous').get().synchronous === 2, 'FULL unavailable');
      check(db.prepare('PRAGMA journal_mode').get().journal_mode === 'delete', 'require DELETE journal');
      transaction(() => {
        if (mode === 'init') {
          db.exec(`CREATE TABLE identity (
            singleton INTEGER PRIMARY KEY CHECK(singleton=1),
            config TEXT NOT NULL, validator TEXT NOT NULL, pub TEXT NOT NULL
          ) STRICT;
          CREATE TABLE locks (
            deployment TEXT NOT NULL, work TEXT NOT NULL, epoch INTEGER NOT NULL,
            digest TEXT NOT NULL, PRIMARY KEY(deployment,work,epoch)
          ) STRICT;
          CREATE TABLE high_water (
            singleton INTEGER PRIMARY KEY CHECK(singleton=1),
            epoch INTEGER NOT NULL CHECK(epoch BETWEEN 0 AND 9007199254740991),
            digest TEXT NOT NULL CHECK(length(digest)=64 AND digest NOT GLOB '*[^0-9a-f]*')
          ) STRICT;`);
          db.prepare('INSERT INTO identity VALUES(1,?,?,?)').run(config, id, member.hex);
          db.prepare('INSERT INTO high_water VALUES(1,0,?)').run(genesis);
        }
        const row = db.prepare('SELECT * FROM identity WHERE singleton=1').get();
        check(row && row.config === config && row.validator === id && row.pub === member.hex, 'database identity mismatch');
        db.prepare('SELECT digest FROM locks WHERE deployment=? AND work=? AND epoch=?');
        // Missing legacy state must fail closed. Never infer genesis on reopen.
        readHighWater();
      });
    } catch (err) {
      if (!closed) db.close();
      throw err;
    }

    function observe(chain, checkpoint) {
      check(!closed, 'closed replica');
      const snapshot = structuredClone(chain);
      const expected = structuredClone(checkpoint);
      return transaction(() => advance(snapshot, expected));
    }

    function vote(authorization, chain, checkpoint, afterCommit) {
      check(!closed, 'closed replica');
      const a = structuredClone(authorization);
      const snapshot = structuredClone(chain);
      const expected = structuredClone(checkpoint);
      const h = authorized(a);
      const p = a.proposal;
      const args = [deployment, workId, p.epoch];
      transaction(() => {
        const tip = advance(snapshot, expected);
        next(p, tip);
        const row = db.prepare('SELECT digest FROM locks WHERE deployment=? AND work=? AND epoch=?').get(...args);
        if (row) check(row.digest === h, 'conflicting durable vote');
        else db.prepare('INSERT INTO locks VALUES(?,?,?,?)').run(...args, h);
      });
      // Optional synchronous fault-injection hook. No signature exists yet.
      if (afterCommit !== undefined) afterCommit();
      return { id, signature: sign(null, voteBytes(id, h), privateKey).toString('hex') };
    }
    return Object.freeze({ vote, observe, close() { if (!closed) { db.close(); closed = true; } } });
  }

  return Object.freeze({ config, genesis: Object.freeze({ epoch: 0, digest: genesis }),
    authorize, digest, verifyCertificate, history, replica });
}

// Masks 0,1,2,3 mean none,A,B,both. The last replica is Byzantine.
export function model(q = 3, lockLoss = false) {
  check(q === 2 || q === 3, 'unsupported quorum');
  check(typeof lockLoss === 'boolean', 'invalid loss flag');
  const honest = [0,1,2];
  const any = [0,1,2,3];
  let assignments = 0, conflicts = 0, witness = null;
  for (const a of (lockLoss ? any : honest)) for (const b of honest)
    for (const c of honest) for (const d of any) {
      const votes = [a,b,c,d];
      assignments++;
      const A = votes.flatMap((v,i) => v & 1 ? [i] : []);
      const B = votes.flatMap((v,i) => v & 2 ? [i] : []);
      if (A.length >= q && B.length >= q) {
        conflicts++;
        witness ??= { votes: votes.map(v => ['none','A','B','both'][v]), A, B };
      }
    }
  return { q, lockLoss, assignments, conflicts, witness };
}
