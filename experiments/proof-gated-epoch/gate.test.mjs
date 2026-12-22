// SPDX-License-Identifier: MIT
import test from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync, createHash } from 'node:crypto';
import { mkdtemp } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { pilot, verifyPublicProcess } from '../blind-work-transform/pilot.mjs';
import { committee, publicHex } from '../durable-epoch-checkpoint/epoch.mjs';
import { enroll, gate } from './gate.mjs';

const keypair = () => generateKeyPairSync('ed25519');
const hash = text => createHash('sha256').update(text, 'utf8').digest('hex');
const copy = x => structuredClone(x);
const other = x => (x[0] === '0' ? '1' : '0') + x.slice(1);

const certificate = (authorization, votes) => ({ authorization, votes });
const CREATE = 'init';
const OPEN = 'reopen';

test('one independently proof-gated durable transition', async t => {
  const dir = await mkdtemp(join(tmpdir(), 'astra-gate-'));
  const active = new Set();
  // Leave the exact temporary directory inside the runner-provided TEMP.
  t.after(async () => {
    for (const r of active) await r.close();
  });
  const fixture = await pilot('Synthetic Astra 6.3 gate fixture only.');
  const { bundle, trust, agentPublic } = fixture;
  const owner = keypair();
  const keys = Array.from({ length: 4 }, keypair);
  const voters = keys.map((k, i) => ({ id: `v${i}`, key: publicHex(k.publicKey) }));
  const setup = { deployment: 'astra63-test', ownerPublic: owner.publicKey,
    agentPublic, trust, voters };
  const e = enroll(setup);
  // In production this copy is authenticated and delivered independently.
  const anchor = Object.freeze({ deployment: e.deployment, owner: e.owner,
    agent: e.agent, genesis: e.genesis, rosterDigest: e.rosterDigest });
  const g = gate(e, anchor);
  const low = committee({ deployment: e.deployment, workId: trust.workId,
    owner: e.owner, seed: trust.workDigest, genesis: e.genesis, voters });
  assert.equal(g.config, low.config);
  function open(i, mode = CREATE) {
    const r = g.replica(join(dir, `voter-${i}.db`), voters[i].id, keys[i].privateKey, mode);
    active.add(r);
    assert.deepEqual(Object.keys(r).sort(), ['close', 'observe', 'vote']);
    return r;
  }
  async function close(r) {
    await r.close();
    active.delete(r);
  }
  const rejectBundle = b => assert.rejects(g.authorize(owner.privateKey, b));

  await t.test('independent enrollment, identities and roster', async () => {
    assert.throws(() => enroll({ ...setup, agentPublic: owner.publicKey }), /must be distinct/);
    assert.throws(() => enroll({ ...setup, ownerPublic: keys[0].publicKey }), /cannot be voters/);
    assert.throws(() => enroll({ ...setup, agentPublic: keys[0].publicKey }), /cannot be voters/);
    assert.throws(() => enroll({ ...setup, deployment: 'bad.id' }), /invalid identifier/);
    assert.throws(() => enroll({ ...setup, deployment: 'a'.repeat(97) }), /invalid gate input|invalid identifier/);
    assert.doesNotThrow(() => enroll({ ...setup, deployment: '_' + 'a'.repeat(95) }));
    assert.throws(() => gate(enroll({ ...setup, agentPublic: keypair().publicKey }), anchor));
    assert.throws(() => gate(enroll({ ...setup, ownerPublic: keypair().publicKey }), anchor));
    assert.throws(() => gate(enroll({ ...setup, deployment: 'other' }), anchor));
    const changed = copy(trust);
    changed.pins[0] += ' ';
    assert.throws(() => gate(enroll({ ...setup, trust: changed }), anchor));
    const work = { ...trust, workDigest: other(trust.workDigest) };
    assert.throws(() => gate(enroll({ ...setup, trust: work }), anchor));
    const roster = copy(voters);
    roster[0].key = publicHex(keypair().publicKey);
    assert.throws(() => gate(enroll({ ...setup, voters: roster }), anchor));
    assert.throws(() => gate({ ...e, trust: changed }, anchor));
    assert.throws(() => gate(e, { ...anchor, owner: publicHex(keypair().publicKey) }));
    await assert.rejects(g.authorize(keypair().privateKey, bundle));
    assert.throws(() => g.replica(join(dir, 'wrong.db'), 'v0', keys[1].privateKey, CREATE));
  });

  await t.test('strict records, bounded strings and inert snapshots', async () => {
    await rejectBundle({ ...bundle, agentPublic: e.agent });
    await rejectBundle({ ...bundle, verify: () => true });
    await rejectBundle({ ...bundle, workId: other(bundle.workId) });
    await rejectBundle({ ...bundle, source: bundle.target });
    await rejectBundle({ ...bundle, original: bundle.original + ' ' });
    await rejectBundle({ ...bundle, proofs: [bundle.proofs[0]] });
    await rejectBundle({ ...bundle, proofs: ['x'.repeat(4 * 1024 * 1024 + 1), 'x'] });
    await rejectBundle({ ...bundle, proofs: ['\ud800', 'x'] });
    const inherited = Object.assign(Object.create({ extra: true }), bundle);
    await rejectBundle(inherited);
    const hidden = copy(bundle);
    Object.defineProperty(hidden, 'extra', { value: true });
    await rejectBundle(hidden);
    const sym = copy(bundle);
    sym[Symbol('extra')] = 1;
    await rejectBundle(sym);
    let touched = false;
    const accessor = copy(bundle);
    Object.defineProperty(accessor, 'original', { enumerable: true, get() {
      touched = true;
      return bundle.original;
    } });
    await rejectBundle(accessor);
    assert.equal(touched, false);
    const sparse = copy(bundle);
    delete sparse.proofs[0];
    await rejectBundle(sparse);
    assert.throws(() => gate({ ...e, extra: 1 }, anchor));
    assert.throws(() => gate(e, { ...anchor, extra: 1 }));
  });

  await t.test('real separate verifier rejects invalid proof chains', async () => {
    const bad = copy(bundle);
    bad.proofs[0] = '{';
    await assert.rejects(verifyPublicProcess(bad, trust, agentPublic));
    await rejectBundle(bad);
    const swapped = copy(bundle);
    swapped.proofs.reverse();
    await assert.rejects(verifyPublicProcess(swapped, trust, agentPublic));
    await rejectBundle(swapped);
    const unrelated = await pilot('Different synthetic artifact.');
    await rejectBundle(unrelated.bundle);
    const splice = copy(bundle);
    splice.proofs[1] = unrelated.bundle.proofs[1];
    await rejectBundle(splice);
  });

  const mutable = copy(bundle);
  const pending = g.authorize(owner.privateKey, mutable);
  mutable.original = 'changed after invocation';
  mutable.proofs.reverse();
  const auth = await pending;
  const actual = await verifyPublicProcess(bundle, trust, agentPublic);
  assert.equal(auth.proposal.ciphertext, hash(actual));
  assert.equal(auth.proposal.epoch, 1);
  assert.equal(auth.proposal.previous, e.genesis);
  assert.ok(Object.isFrozen(auth.proposal));
  const replicas = keys.map((_, i) => open(i));

  await t.test('valid owner signatures cannot bypass proof checks or consume a lock', async () => {
    const p = auth.proposal;
    const fakeEvidence = low.authorize(owner.privateKey, low.genesis,
      p.ciphertext, other(p.evidence));
    const fakeResult = low.authorize(owner.privateKey, low.genesis,
      other(p.ciphertext), p.evidence);
    await assert.rejects(replicas[0].vote(fakeEvidence, bundle), /verified reconstruction/);
    await assert.rejects(replicas[0].vote(fakeResult, bundle), /verified reconstruction/);
    await assert.rejects(replicas[0].vote({ ...auth, extra: true }, bundle));
    const wrong = copy(auth);
    wrong.proposal.workId = other(p.workId);
    await assert.rejects(replicas[0].vote(wrong, bundle));
    const malformed = copy(bundle);
    malformed.proofs[1] = 'not a serialized proof';
    await assert.rejects(replicas[0].vote(auth, malformed));
  });

  const changingAuth = copy(auth);
  const changingBundle = copy(bundle);
  const first = replicas[0].vote(changingAuth, changingBundle);
  changingAuth.proposal.ciphertext = other(auth.proposal.ciphertext);
  changingBundle.proofs[0] = 'invalid after invocation';
  const votes = [await first, await replicas[1].vote(auth, bundle),
    await replicas[2].vote(auth, bundle)];
  const cert = certificate(auth, votes);
  const digest = low.verifyCertificate(cert);
  const publicGate = gate(copy(e), copy(anchor));
  const expected = { epoch: 1, digest, ciphertext: hash(actual), evidence: auth.proposal.evidence };

  await t.test('independent public verification and exact evidence replay', async () => {
    assert.deepEqual(await publicGate.verifyCertificate(cert, bundle), expected);
    assert.deepEqual(await publicGate.verifyCertificate(copy(cert), copy(bundle)), expected);
    const mutableCert = copy(cert);
    const mutableProof = copy(bundle);
    const checking = publicGate.verifyCertificate(mutableCert, mutableProof);
    mutableCert.authorization.proposal.evidence = other(auth.proposal.evidence);
    mutableProof.proofs[0] = 'changed';
    assert.deepEqual(await checking, expected);
    await assert.rejects(publicGate.verifyCertificate({ ...auth, votes }, bundle), /unexpected record shape/);
    await assert.rejects(publicGate.verifyCertificate({ ...cert, extra: true }, bundle), /unexpected record shape/);
    const extraAuth = copy(cert);
    extraAuth.authorization.extra = true;
    await assert.rejects(publicGate.verifyCertificate(extraAuth, bundle), /unexpected record shape/);
    const extraVote = copy(cert);
    extraVote.votes[0].extra = true;
    await assert.rejects(publicGate.verifyCertificate(extraVote, bundle), /unexpected record shape/);
    const corrupt = copy(cert);
    corrupt.authorization.proposal.ciphertext = other(auth.proposal.ciphertext);
    await assert.rejects(publicGate.verifyCertificate(corrupt, bundle));
    const duplicate = certificate(auth, [votes[0], votes[0], votes[2]]);
    await assert.rejects(publicGate.verifyCertificate(duplicate, bundle));
    await assert.rejects(publicGate.verifyCertificate(certificate(auth, votes.slice(0, 2)), bundle));
    const wrongProof = copy(bundle);
    wrongProof.proofs.reverse();
    await assert.rejects(publicGate.verifyCertificate(cert, wrongProof));
    const later = copy(cert);
    later.authorization.proposal.epoch = 2;
    later.authorization.proposal.previous = digest;
    await assert.rejects(publicGate.verifyCertificate(later, bundle), /only genesis/);
    const next = low.authorize(owner.privateKey, { epoch: 1, digest },
      auth.proposal.ciphertext, auth.proposal.evidence);
    await assert.rejects(replicas[3].vote(next, bundle), /only genesis/);
  });

  await t.test('even a raw quorum on false evidence fails the gate', async () => {
    // Isolated adversarial test stores. Never duplicate production signing keys.
    const fake = low.authorize(owner.privateKey, low.genesis,
      auth.proposal.ciphertext, other(auth.proposal.evidence));
    const rawVotes = [];
    for (let i = 0; i < 3; i++) {
      const raw = low.replica(join(dir, `adversarial-${i}.db`), voters[i].id,
        keys[i].privateKey, CREATE);
      try { rawVotes.push(await raw.vote(fake, [], low.genesis)); }
      finally { await raw.close(); }
    }
    const alternate = certificate(fake, rawVotes);
    assert.equal(low.verifyCertificate(alternate), low.digest(fake.proposal));
    await assert.rejects(publicGate.verifyCertificate(alternate, bundle), /verified reconstruction/);
    await assert.rejects(replicas[3].observe(alternate, bundle), /verified reconstruction/);
  });

  await t.test('observed checkpoint rejects past votes across reopen', async () => {
    assert.deepEqual(await replicas[3].observe(cert, bundle), expected);
    await assert.rejects(replicas[3].vote(auth, bundle));
    await close(replicas[3]);
    const reopened = open(3, OPEN);
    await assert.rejects(reopened.vote(auth, bundle));
    assert.deepEqual(await publicGate.verifyCertificate(cert, bundle), expected);
    await close(reopened);
  });
});
