// SPDX-License-Identifier: MIT
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { committee, sha256 } from '../durable-epoch-checkpoint/epoch.mjs';
import { types } from 'node:util';
import { EMPTY_ROOT, createHashTree, evidenceHash, verifyHashInclusion, verifyConsistency } from '../exact-evidence-log/evidence-log.mjs';

const DOMAIN = 'astra/durable-witnessed-exact-evidence/v1';
const DEPLOYMENT = 'astra-exact-witness-v1';
const WORK = 'exact-evidence-append-v1';
const HERE = dirname(fileURLToPath(import.meta.url));
const HEX = /^[0-9a-f]{64}$/;

function check(ok, message) {
  if (!ok) throw new Error(message);
}

const MAX_EPOCHS = 256;
const MAX_DOCUMENT = 1048576;
const MAX_ANCHOR_BYTES = 8 * MAX_DOCUMENT;
const MAX_PROOF = 1536;

// Project only bounded schema fields into fresh ordinary objects. Never invoke
// input getters, iterators, conversion hooks or proxy reflection traps.
function data(value, name) {
  const d = Object.getOwnPropertyDescriptor(value, name);
  check(d && d.enumerable && Object.hasOwn(d, 'value'), 'invalid witness object');
  return d.value;
}

function exact(value, names) {
  check(value !== null && typeof value === 'object' && !types.isProxy(value) &&
    !Array.isArray(value) && Object.getPrototypeOf(value) === Object.prototype &&
    !types.isNativeError(value) && !types.isBoxedPrimitive(value) &&
    !types.isDate(value) && !types.isRegExp(value) && !types.isMap(value) &&
    !types.isSet(value) && !types.isWeakMap(value) && !types.isWeakSet(value) &&
    !types.isPromise(value) && !types.isAnyArrayBuffer(value) &&
    !ArrayBuffer.isView(value) && !types.isArgumentsObject(value) &&
    !types.isModuleNamespaceObject(value) &&
    Reflect.ownKeys(value).length === names.length, 'invalid witness object');
  for (const name of names) data(value, name);
}

function record(value, schema) {
  const names = Object.keys(schema);
  exact(value, names);
  const out = {};
  for (const name of names) out[name] = schema[name](data(value, name));
  return out;
}

function list(value, min, max, read, message) {
  check(!types.isProxy(value) && Array.isArray(value) &&
    Object.getPrototypeOf(value) === Array.prototype, message);
  const n = Object.getOwnPropertyDescriptor(value, 'length').value;
  check(n >= min && n <= max && Reflect.ownKeys(value).length === n + 1, message);
  const out = [];
  for (let i = 0; i < n; i++) out.push(read(data(value, String(i))));
  return out;
}

function text(value, limit, message) {
  check(typeof value === 'string' && value.length > 0 && value.length <= limit &&
    value.isWellFormed() && Buffer.byteLength(value, 'utf8') <= limit, message);
  return value;
}

const identity = v => text(v, 96, 'invalid identity');
const publicKey = v => text(v, 88, 'invalid SPKI');
const signature = v => text(v, 128, 'invalid signature');
const proof = v => text(v, MAX_PROOF, 'invalid witness proof');

function integer(value) {
  check(Number.isSafeInteger(value) && value >= 0 && !Object.is(value, -0),
    'invalid witness integer');
  return value;
}

function readCheckpoint(value) {
  return record(value, { epoch: integer, digest, root: digest });
}

function readAppend(value) {
  return record(value, { bundle: v => text(v, MAX_DOCUMENT, 'invalid bundle'),
    anchorId: digest, index: integer, size: integer, root: digest,
    inclusion: proof, consistency: proof });
}

function readAuthorization(value) {
  return record(value, { proposal: p => record(p, { config: digest,
    deployment: identity, workId: identity, epoch: integer, previous: digest,
    commitment: digest, ciphertext: digest, evidence: digest }),
    ownerSignature: signature });
}

function readCertificate(value) {
  return record(value, { authorization: readAuthorization,
    votes: votes => list(votes, 3, 3,
      v => record(v, { id: identity, signature }), 'need exactly three votes') });
}

function hash(value) {
  return sha256(Buffer.from(value, 'utf8'));
}

function digest(value) {
  check(typeof value === 'string' && value.length === 64 && HEX.test(value), 'invalid witness digest');
  return value;
}

// All policy input is authenticated independently of submitted evidence.
// Each position has a finite, fixed set of permitted canonical anchor texts.
export function witnessPolicy(input) {
  let remaining = MAX_ANCHOR_BYTES;
  function anchorText(value) {
    const s = text(value, MAX_DOCUMENT, 'invalid anchor text');
    remaining -= Buffer.byteLength(s, 'utf8');
    check(remaining >= 0, 'anchor byte budget exceeded');
    // Detach retained substrings from potentially much larger caller strings.
    return Buffer.from(s, 'utf8').toString('utf8');
  }
  const { owner, voters, anchors } = record(input, {
    owner: publicKey,
    voters: vs => list(vs, 4, 4, v => record(v, { id: identity, key: publicKey }),
      'need four voters'),
    anchors: rows => list(rows, 1, MAX_EPOCHS,
      row => list(row, 1, 4, anchorText, 'invalid anchor set'), 'invalid anchor schedule')
  });
  const trusted = anchors.map(row => {
    const entries = new Map();
    for (const s of row) {
      const id = hash(s);
      check(!entries.has(id), 'duplicate anchor pin');
      entries.set(id, s);
    }
    return entries;
  });
  const schedule = trusted.map(row => [...row.keys()].sort());
  const seed = hash(JSON.stringify([DOMAIN, 'policy', schedule]));
  const genesisDigest = hash(JSON.stringify([DOMAIN, 'genesis', seed, EMPTY_ROOT]));
  const c = committee({ deployment: DEPLOYMENT, workId: WORK, owner, voters,
    seed, genesis: genesisDigest });
  const genesis = Object.freeze({ ...c.genesis, root: EMPTY_ROOT });

  function readChain(chain) {
    return list(chain, 0, trusted.length, readCertificate, 'invalid history length');
  }

  function history(chain, checkpoint) {
    const tip = c.history(chain, { epoch: checkpoint.epoch, digest: checkpoint.digest });
    const seen = new Set();
    const tree = createHashTree();
    let root = EMPTY_ROOT;
    for (const cert of chain) {
      const p = cert.authorization.proposal;
      check(!seen.has(p.evidence), 'duplicate certified evidence');
      seen.add(p.evidence);
      root = tree.append(p.evidence).root;
      check(root === p.ciphertext, 'inconsistent certified root');
    }
    check(root === checkpoint.root, 'wrong pinned root');
    return { tip, root, seen };
  }

  function inspect(chain, checkpoint, append) {
    exact(append, ['bundle', 'anchorId', 'index', 'size', 'root', 'inclusion', 'consistency']);
    const { tip, root, seen } = history(chain, checkpoint);
    const i = tip.epoch;
    check(i < trusted.length, 'anchor schedule exhausted');
    check(append.index === i && !Object.is(append.index, -0) && append.size === i + 1,
      'wrong append position or size');
    const anchor = trusted[i].get(digest(append.anchorId));
    check(anchor !== undefined, 'untrusted anchor');
    digest(append.root);
    check(typeof append.bundle === 'string', 'invalid bundle');
    verifyConsistency(i, root, i + 1, append.root, append.consistency);
    const leaf = evidenceHash(append.bundle, anchor);
    check(!seen.has(leaf), 'duplicate certified evidence');
    verifyHashInclusion(leaf, i, i + 1, append.root, append.inclusion);
    return { tip, leaf, root: append.root };
  }

  function bind(authorization, inspected) {
    const p = authorization.proposal;
    const { tip, root, leaf } = inspected;
    check(p.epoch === tip.epoch + 1 && p.previous === tip.digest,
      'wrong authorized predecessor');
    check(p.ciphertext === root && p.evidence === leaf, 'wrong authorized root or leaf');
    return c.digest(p);
  }

  function authorize(ownerKey, chain, checkpoint, append) {
    const h = readChain(chain), pin = readCheckpoint(checkpoint), a = readAppend(append);
    const { tip, root, leaf } = inspect(h, pin, a);
    return c.authorize(ownerKey, tip, root, leaf);
  }

  // The prior checkpoint is an external input. The new tip is a result.
  function verifyAppend(chain, checkpoint, append, certificate) {
    const h = readChain(chain), pin = readCheckpoint(checkpoint), a = readAppend(append);
    const cert = readCertificate(certificate);
    const inspected = inspect(h, pin, a);
    const certified = c.verifyCertificate(cert);
    check(bind(cert.authorization, inspected) === certified, 'certificate mismatch');
    const next = { epoch: inspected.tip.epoch + 1, digest: certified };
    c.history([...h, cert], next);
    return Object.freeze({ ...next, root: inspected.root });
  }

  function verifyHistory(chain, checkpoint) {
    const h = readChain(chain), pin = readCheckpoint(checkpoint);
    const { tip, root } = history(h, pin);
    return Object.freeze({ ...tip, root });
  }

  function openWitness(id, privateKey, mode) {
    const member = voters.find(v => v.id === id);
    check(member, 'unknown witness');
    // Only a fixed directory and a digest of the pinned public key determine
    // the filename. Changing the policy cannot silently select a fresh store.
    const path = join(HERE, `witness-${hash(member.key)}.sqlite`);
    const replica = c.replica(path, id, privateKey, mode);

    function vote(chain, checkpoint, append, authorization) {
      const h = readChain(chain), pin = readCheckpoint(checkpoint), a = readAppend(append);
      const auth = readAuthorization(authorization);
      const inspected = inspect(h, pin, a);
      bind(auth, inspected);
      // The committee verifies the owner signature, checks durable ancestry,
      // commits the vote lock, then signs. No raw replica or hook escapes.
      return replica.vote(auth, h, inspected.tip);
    }

    function observe(chain, checkpoint) {
      const h = readChain(chain), pin = readCheckpoint(checkpoint);
      const { tip, root } = history(h, pin);
      const durable = replica.observe(h, tip);
      return Object.freeze({ ...durable, root });
    }

    return Object.freeze({ vote, observe, close: () => replica.close() });
  }

  return Object.freeze({ config: c.config, genesis, authorize, verifyAppend,
    verifyHistory, openWitness });
}
