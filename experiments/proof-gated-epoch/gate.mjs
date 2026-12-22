// SPDX-License-Identifier: MIT
import { createPublicKey, createHash } from 'node:crypto';
import { verifyPublicProcess } from '../blind-work-transform/pilot.mjs';
import { committee, publicHex } from '../durable-epoch-checkpoint/epoch.mjs';

const HEX = /^[0-9a-f]{64}$/;
const SPKI = /^302a300506032b6570032100[0-9a-f]{64}$/;
const ID = /^([A-Za-z0-9_-]{1,96})$/;
const MAX = 4 * 1024 * 1024;
const fields = (s) => s.split(' ');

function requireThat(ok, reason = 'invalid gate input') {
  if (!ok) throw new TypeError(reason);
}

// Ordinary parsed JSON only. Reject accessors and hidden fields.
// Proxies are outside the input model. Reflection can invoke proxy traps.
// Never stringify an untrusted object directly.
function snapshot(value) {
  let remaining = 16 * 1024 * 1024;
  let nodes = 4096;
  function copy(x, depth) {
    requireThat(--nodes >= 0 && depth <= 16, 'input complexity');
    if (typeof x === 'string') {
      requireThat(x.length <= MAX && x.isWellFormed(), 'invalid string');
      remaining -= Buffer.byteLength(x, 'utf8');
      requireThat(remaining >= 0, 'input size');
      return x;
    }
    if (x === null || typeof x === 'boolean') return x;
    if (typeof x === 'number') {
      requireThat(Number.isSafeInteger(x) && !Object.is(x, -0));
      return x;
    }
    requireThat(typeof x === 'object');
    const array = Array.isArray(x);
    requireThat(Object.getPrototypeOf(x) === (array ? Array.prototype : Object.prototype), 'invalid prototype');
    const keys = Reflect.ownKeys(x);
    requireThat(keys.length <= 256);
    const out = array ? [] : {};
    if (array) {
      const n = Object.getOwnPropertyDescriptor(x, 'length').value;
      requireThat(n <= 64 && keys.length === n + 1, 'invalid array');
      for (let i = 0; i < n; i++) requireThat(keys[i] === String(i));
      requireThat(keys[n] === 'length');
    }
    for (const k of keys) {
      if (array && k === 'length') continue;
      requireThat(typeof k === 'string' && /^[A-Za-z0-9_]{1,64}$/.test(k));
      requireThat(!['__proto__', 'prototype', 'constructor'].includes(k));
      const d = Object.getOwnPropertyDescriptor(x, k);
      requireThat(d && d.enumerable && Object.hasOwn(d, 'value'), 'accessor or hidden field');
      Object.defineProperty(out, k, { value: copy(d.value, depth + 1), enumerable: true });
    }
    return Object.freeze(out);
  }
  return copy(value, 0);
}

function exact(x, names) {
  requireThat(x && typeof x === 'object' && !Array.isArray(x));
  const expected = fields(names);
  requireThat(Object.keys(x).length === expected.length && expected.every(k => Object.hasOwn(x, k)), 'unexpected record shape');
  return x;
}
function string(x, max = MAX) {
  requireThat(typeof x === 'string' && x.length > 0 && Buffer.byteLength(x, 'utf8') <= max);
  return x;
}
function hex(x) {
  requireThat(HEX.test(string(x, 64)), 'invalid digest');
  return x;
}
function id(x) {
  requireThat(ID.test(string(x, 96)), 'invalid identifier');
  return x;
}
function pair(x) {
  requireThat(Array.isArray(x) && x.length === 2);
  x.forEach(v => string(v));
  return x;
}
function keyFromHex(x) {
  requireThat(SPKI.test(string(x, 88)), 'invalid Ed25519 SPKI');
  const key = createPublicKey({ key: Buffer.from(x, 'hex'), format: 'der', type: 'spki' });
  requireThat(key.asymmetricKeyType === 'ed25519' && publicHex(key) === x);
  return key;
}
function signature(x) {
  string(x, 88);
  const bytes = Buffer.from(x, 'base64');
  requireThat(bytes.length === 64 && bytes.toString('base64') === x, 'invalid signature encoding');
}
function epochSignature(x) { if (typeof x !== 'string' || !/^[0-9a-f]{128}$/.test(x)) throw new Error('Invalid epoch signature'); }
function hash(text) {
  return createHash('sha256').update(text, 'utf8').digest('hex');
}
// All protocol encodings are fixed-position arrays of validated primitives.
function bind(domain, ...values) {
  return hash(JSON.stringify([`astra/proof-gated-epoch/v1/${domain}`, ...values]));
}
function manifest(t) {
  exact(t, 'source target workId workDigest cipherDigest pins bindingSignature');
  string(t.source, 1024);
  string(t.target, 1024);
  requireThat(t.source !== t.target);
  hex(t.workId);
  hex(t.workDigest);
  hex(t.cipherDigest);
  pair(t.pins);
  signature(t.bindingSignature);
  return bind('manifest', t.source, t.target, t.workId, t.workDigest,
    t.cipherDigest, t.pins[0], t.pins[1], t.bindingSignature);
}
function roster(voters) {
  requireThat(Array.isArray(voters) && voters.length === 4);
  const ids = new Set();
  const keys = new Set();
  for (const v of voters) {
    exact(v, 'id key');
    ids.add(id(v.id));
    keyFromHex(v.key);
    keys.add(v.key);
  }
  requireThat(ids.size === 4 && keys.size === 4, 'duplicate voter');
  return bind('roster', voters.map(v => [v.id, v.key]));
}

// Trusted provisioning only. The caller authenticates every argument out of band.
export function enroll({ deployment, ownerPublic, agentPublic, trust, voters }) {
  const owner = publicHex(ownerPublic);
  const agent = publicHex(agentPublic);
  keyFromHex(owner);
  keyFromHex(agent);
  const data = snapshot({ deployment, owner, agent, trust, voters });
  return derive(data);
}

function derive(data) {
  const { deployment, owner, agent, trust, voters } = data;
  id(deployment);
  keyFromHex(owner);
  keyFromHex(agent);
  const trustDigest = manifest(trust);
  const rosterDigest = roster(voters);
  requireThat(owner !== agent, 'owner and agent must be distinct');
  requireThat(voters.every(v => v.key !== owner && v.key !== agent),
    'owner and agent cannot be voters');
  const genesis = bind('genesis', deployment, owner, agent, trust.workId,
    trust.workDigest, trust.cipherDigest, trustDigest, rosterDigest);
  return snapshot({ deployment, owner, agent, trust, voters, trustDigest, rosterDigest, genesis });
}

// Both arguments are local provisioning data, never fields of a proof request.
// The independent anchor authenticates the entire enrollment and the roster.
export function gate(enrollment, anchor) {
  const e = exact(snapshot(enrollment), 'deployment owner agent trust voters trustDigest rosterDigest genesis');
  const a = exact(snapshot(anchor), 'deployment owner agent genesis rosterDigest');
  const d = derive(e);
  for (const k of ['genesis', 'trustDigest', 'rosterDigest']) {
    requireThat(e[k] === d[k], 'inconsistent enrollment');
  }
  for (const k of Object.keys(a)) requireThat(e[k] === a[k], 'untrusted enrollment');
  const t = e.trust;
  const agent = keyFromHex(e.agent);
  const pins = snapshot({ deployment: e.deployment, workId: t.workId, owner: e.owner,
    seed: t.workDigest, genesis: e.genesis, voters: e.voters });
  const c = committee(pins);
  const genesis = snapshot(c.genesis);
  const config = hex(c.config);
  requireThat(genesis.epoch === 0 && genesis.digest === e.genesis);

  function bundle(input) {
    const b = exact(snapshot(input), 'source target workId original proofs');
    requireThat(b.source === t.source && b.target === t.target && b.workId === t.workId, 'wrong work or context');
    requireThat(hash(string(b.original)) === t.cipherDigest, 'wrong original');
    pair(b.proofs);
    return b;
  }
  function evidence(b) {
    return bind('evidence', config, 1, e.genesis, b.source, b.target,
      b.workId, b.original, b.proofs[0], b.proofs[1]);
  }
  async function reconstruct(b) {
    const result = await verifyPublicProcess(b, t, agent);
    string(result);
    requireThat(result.isWellFormed(), 'invalid reconstructed ciphertext');
    return Object.freeze({ ciphertext: hash(result), evidence: evidence(b) });
  }
  function proposal(p) {
    exact(p, 'config deployment workId epoch previous commitment ciphertext evidence');
    requireThat(p.epoch === 1 && p.previous === genesis.digest, 'only genesis to epoch one');
    requireThat(p.config === config && p.deployment === e.deployment &&
      p.workId === t.workId && p.commitment === t.workDigest, 'wrong committee or work');
    hex(p.ciphertext);
    hex(p.evidence);
    return p;
  }
  function checkResult(p, computed) {
    requireThat(p.ciphertext === computed.ciphertext && p.evidence === computed.evidence,
      'proposal does not bind verified reconstruction');
  }
  async function authorize(ownerPrivate, input) {
    const b = bundle(input);
    requireThat(publicHex(createPublicKey(ownerPrivate)) === e.owner, 'wrong owner');
    const computed = await reconstruct(b);
    const auth = snapshot(c.authorize(ownerPrivate, genesis, computed.ciphertext, computed.evidence));
    exact(auth, 'proposal ownerSignature');
    epochSignature(auth.ownerSignature);
    checkResult(proposal(auth.proposal), computed);
    return auth;
  }
  async function checkedCertificate(cert, b) {
    exact(cert, 'authorization votes');
    const auth = exact(cert.authorization, 'proposal ownerSignature');
    const p = proposal(auth.proposal);
    epochSignature(auth.ownerSignature);
    requireThat(Array.isArray(cert.votes), 'invalid votes');
    for (const vote of cert.votes) {
      exact(vote, 'id signature');
      id(vote.id);
      epochSignature(vote.signature);
    }
    // The pinned committee verifies signatures, membership and quorum.
    const digest = hex(c.verifyCertificate(cert));
    requireThat(digest === c.digest(p), 'certificate digest mismatch');
    const result = await reconstruct(b);
    checkResult(p, result);
    return Object.freeze({ epoch: 1, digest, ciphertext: result.ciphertext, evidence: result.evidence });
  }
  async function verifyCertificate(certInput, input) {
    const cert = snapshot(certInput);
    const b = bundle(input);
    return checkedCertificate(cert, b);
  }
  function replica(path, voterId, privateKey, mode) {
    const voter = e.voters.find(v => v.id === id(voterId));
    requireThat(voter && publicHex(createPublicKey(privateKey)) === voter.key, 'wrong voter');
    const raw = c.replica(path, voterId, privateKey, mode);
    let closed = false;
    let observed = false;
    function open() { requireThat(!closed, 'replica closed'); }
    async function vote(authInput, input) {
      open();
      const auth = exact(snapshot(authInput), 'proposal ownerSignature');
      const p = proposal(auth.proposal);
      epochSignature(auth.ownerSignature);
      const b = bundle(input);
      requireThat(!observed, 'past vote');
      const result = await reconstruct(b);
      checkResult(p, result);
      open();
      requireThat(!observed, 'past vote');
      // No lock is requested until independent proof verification succeeds.
      // The durable module validates owner authorization and persisted ancestry.
      return raw.vote(auth, [], genesis);
    }
    async function observe(certInput, input) {
      open();
      const cert = snapshot(certInput);
      const b = bundle(input);
      const checked = await checkedCertificate(cert, b);
      open();
      const checkpoint = Object.freeze({ epoch: 1, digest: checked.digest });
      await raw.observe([cert], checkpoint);
      observed = true;
      return checked;
    }
    function close() {
      if (!closed) {
        closed = true;
        return raw.close();
      }
    }
    return Object.freeze({ vote, observe, close });
  }
  return Object.freeze({ config, genesis, authorize, verifyCertificate, replica });
}
