// SPDX-License-Identifier: MIT
import test from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { unlinkSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { committee, publicHex, sha256 } from '../durable-epoch-checkpoint/epoch.mjs';
import { EMPTY_ROOT, createEvidenceLog, evidenceHash } from '../exact-evidence-log/evidence-log.mjs';
import { runAudit, serializeAudit } from '../portable-work-audit/relay.mjs';
import { witnessPolicy } from './witness.mjs';

const here = dirname(fileURLToPath(import.meta.url));
const key = () => generateKeyPairSync('ed25519').privateKey;
const hash = text => sha256(Buffer.from(text, 'utf8'));
const flip = text => (text[0] === '0' ? '1' : '0') + text.slice(1);

async function audit() {
  const { bundle, anchor } = await runAudit();
  return serializeAudit(bundle, anchor);
}

function append(log, audit) {
  const { index, size, root } = log.append(audit.bundle, audit.anchor);
  return { bundle: audit.bundle, anchorId: hash(audit.anchor), index, size, root,
    inclusion: log.inclusion(index, size), consistency: log.consistency(index, size) };
}

function lab(anchors) {
  const owner = key();
  const keys = Array.from({ length: 4 }, key);
  const pins = { owner: publicHex(owner),
    voters: keys.map((k, i) => ({ id: `v${i}`, key: publicHex(k) })), anchors };
  const policy = witnessPolicy(pins);
  const replicas = [];
  const created = new Set();
  function open(i, mode = 'init') {
    const r = witnessPolicy(pins).openWitness(`v${i}`, keys[i], mode);
    replicas[i] = r;
    created.add(i);
    return r;
  }
  function reopen(i) {
    replicas[i].close();
    return open(i, 'reopen');
  }
  function close() {
    for (const r of replicas) r?.close();
    for (const i of created) {
      const name = `witness-${hash(pins.voters[i].key)}.sqlite`;
      unlinkSync(join(here, name));
    }
  }
  return { owner, keys, pins, policy, replicas, open, reopen, close };
}

function certify(rs, chain, pin, a, authorization) {
  return { authorization, votes: rs.map(r => r.vote(chain, pin, a, authorization)) };
}

test('two real audits, durable witnessed heads, pinned verification and adversarial cases', async () => {
  const A = await audit();
  const B = await audit();
  const leafA = evidenceHash(A.bundle, A.anchor);
  const leafB = evidenceHash(B.bundle, B.anchor);
  assert.notEqual(leafA, leafB);
  assert.notEqual(A.anchor, B.anchor);
  const log = createEvidenceLog();
  const a = append(log, A);
  const b = append(log, B);
  const competing = append(createEvidenceLog(), B);
  assert.equal(a.root, leafA);
  assert.equal(competing.root, leafB);
  assert.equal(b.index, 1);
  assert.equal(b.size, 2);
  assert.equal(a.index, 0);
  assert.equal(a.size, 1);
  assert.equal(a.inclusion, '[]');
  assert.equal(a.consistency, '[]');
  assert.equal(b.inclusion, JSON.stringify([leafA]));
  assert.equal(b.consistency, JSON.stringify([leafB]));
  assert.equal(b.root, sha256(Buffer.concat([Buffer.of(1),
    Buffer.from(leafA, 'hex'), Buffer.from(leafB, 'hex')])));

  // Both initial candidates are explicitly trusted so the conflicting
  // authorization reaches the durable lock, even after reopening SQLite.
  // A remains permitted at position two to exercise duplicate rejection.
  const schedule = [[A.anchor, B.anchor], [A.anchor, B.anchor]];
  const f = lab(schedule);
  const foreign = lab(schedule);
  try {
    const { policy: p, pins, owner, replicas: rs } = f;
    const verifier = witnessPolicy(structuredClone(pins));
    const zero = verifier.genesis;
    assert.equal(zero.epoch, 0);
    assert.equal(zero.root, EMPTY_ROOT);
    assert.deepEqual(verifier.verifyHistory([], zero), zero);
    assert.throws(() => f.open(0, 'reopen'), /ENOENT/);
    for (let i = 0; i < 4; i++) f.open(i);
    assert.throws(() => f.open(0), /EEXIST/);
    assert.throws(() => p.openWitness('v0', f.keys[1], 'reopen'), /signer/);
    assert.throws(() => p.openWitness('../outside', f.keys[0], 'init'), /unknown/);
    assert.deepEqual(Reflect.ownKeys(rs[0]).sort(), ['close', 'observe', 'vote']);
    assert.deepEqual(Reflect.ownKeys(p).sort(),
      ['authorize', 'config', 'genesis', 'openWitness', 'verifyAppend', 'verifyHistory']);
    assert.ok(Object.isFrozen(p) && Object.isFrozen(rs[0]));
    assert.throws(() => p.openWitness('v0', f.keys[0], '../outside.sqlite'),
      /explicit init or reopen required/);

    const authA = p.authorize(owner, [], zero, a);
    const authOther = p.authorize(owner, [], zero, competing);
    assert.equal(authA.proposal.ciphertext, a.root);
    assert.equal(authA.proposal.evidence, leafA);
    assert.equal(authA.proposal.previous, zero.digest);
    assert.equal(authA.proposal.epoch, 1);
    const scheduleIds = schedule.map(row => row.map(hash).sort());
    const domain = 'astra/durable-witnessed-exact-evidence/v1';
    const seed = hash(JSON.stringify([domain, 'policy', scheduleIds]));
    assert.equal(authA.proposal.commitment, seed);
    assert.equal(authA.proposal.config, p.config);
    assert.equal(authA.proposal.deployment, 'astra-exact-witness-v1');
    assert.equal(authA.proposal.workId, 'exact-evidence-append-v1');
    assert.equal(zero.digest, hash(JSON.stringify([domain, 'genesis', seed, EMPTY_ROOT])));
    const underlying = committee({ deployment: authA.proposal.deployment,
      workId: authA.proposal.workId, owner: pins.owner, voters: pins.voters,
      seed, genesis: zero.digest });
    assert.equal(underlying.config, p.config);
    assert.throws(() => rs[0].vote([], zero, a, { ...authA,
      proposal: { ...authA.proposal, commitment: flip(seed) } }), /wrong work commitment/);
    assert.throws(() => rs[0].vote([], zero, a, { ...authA,
      proposal: { ...authA.proposal, evidence: leafB } }), /wrong authorized root or leaf/);
    assert.throws(() => rs[0].vote([], zero, a, { ...authA,
      proposal: { ...authA.proposal, ciphertext: competing.root } }), /wrong authorized root or leaf/);
    assert.throws(() => p.authorize(key(), [], zero, a), /signer/);
    assert.throws(() => rs[0].vote([], zero, a, authOther), /root or leaf/);
    assert.throws(() => rs[0].vote([], zero, a,
      { ...authA, ownerSignature: flip(authA.ownerSignature) }), /owner/);

    const wrongPins = { ...pins, anchors: [[B.anchor], [B.anchor]] };
    const wrong = witnessPolicy(wrongPins);
    assert.notEqual(wrong.config, p.config);
    assert.throws(() => wrong.authorize(owner, [], wrong.genesis, a), /untrusted anchor/);
    assert.throws(() => wrong.openWitness('v0', f.keys[0], 'reopen'), /identity/);
    assert.throws(() => rs[0].vote([], zero, { ...a, anchorId: hash(B.anchor) }, authA),
      /^Error: Evidence log rejected\.$/);
    assert.throws(() => rs[0].vote([], zero, { ...a, anchorId: hash('unknown') }, authA), /untrusted/);
    assert.throws(() => rs[0].vote([], zero, { ...a, anchor: A.anchor }, authA), /object/);
    assert.throws(() => rs[0].vote([], zero, { ...a, bundle: a.bundle + ' ' }, authA),
      /Evidence log rejected\.|invalid bundle/);
    assert.throws(() => rs[0].vote([], zero, { ...a, bundle: B.bundle }, authA),
      /^Error: Evidence log rejected\.$/);
    assert.throws(() => rs[0].vote([], { ...zero, root: flip(EMPTY_ROOT) }, a, authA), /root/);
    for (const change of [{ index: 1 }, { index: -0 }, { size: 0 }, { size: 2 },
      { root: 'bad' }, { root: flip(a.root) }, { inclusion: '[ ]' },
      { inclusion: JSON.stringify([leafB]) }, { consistency: 'invalid' },
      { consistency: JSON.stringify([leafA]) }]) {
      const expected = Object.is(change.index, -0) ? /invalid witness integer/ :
        ('index' in change || 'size' in change) ? /wrong append position or size/ :
        change.root === 'bad' ? /invalid witness digest/ : /^Error: Evidence log rejected\.$/;
      assert.throws(() => rs[0].vote([], zero, { ...a, ...change }, authA), expected);
    }

    let hookCalled = false;
    const firstVote = rs[0].vote([], zero, a, authA, () => { hookCalled = true; });
    assert.equal(hookCalled, false);
    assert.equal(firstVote.id, 'v0');
    f.reopen(0);
    assert.throws(() => rs[0].vote([], zero, competing, authOther), /conflicting durable vote/);
    assert.deepEqual(rs[0].vote([], zero, a, authA), firstVote);
    const first = { authorization: authA, votes: [firstVote,
      rs[1].vote([], zero, a, authA), rs[2].vote([], zero, a, authA)] };
    const one = verifier.verifyAppend([], zero, a, first);
    assert.equal(one.epoch, 1);
    assert.equal(one.digest, underlying.verifyCertificate(first));
    assert.equal(one.digest, underlying.digest(authA.proposal));
    assert.equal(one.root, a.root);
    assert.deepEqual(verifier.verifyHistory([first], one), one);
    assert.throws(() => verifier.verifyAppend([], zero, competing, first), /root or leaf/);
    assert.throws(() => verifier.verifyAppend([], zero, { ...a, bundle: B.bundle }, first),
      /^Error: Evidence log rejected\.$/);
    assert.throws(() => verifier.verifyAppend([], zero, { ...a, inclusion: 'bad' }, first),
      /^Error: Evidence log rejected\.$/);
    assert.throws(() => verifier.verifyHistory([first], { ...one, root: flip(one.root) }), /root/);
    assert.throws(() => verifier.verifyHistory([first], { ...one, digest: flip(one.digest) }), /checkpoint/);
    assert.throws(() => verifier.verifyHistory([], one), /checkpoint/);
    assert.throws(() => verifier.verifyHistory([first, first], one), /skipped/);
    for (const [mutate, expected] of [
      [cert => cert.votes.pop(), /need exactly three votes/],
      [cert => { cert.votes[1] = cert.votes[0]; }, /unknown or duplicate voter/],
      [cert => cert.votes.push(cert.votes[0]), /need exactly three votes/],
      [cert => { cert.votes[0].signature = flip(cert.votes[0].signature); }, /invalid vote/],
      [cert => { cert.authorization.ownerSignature = flip(cert.authorization.ownerSignature); }, /invalid owner signature/],
      [cert => { cert.authorization.proposal.evidence = leafB; }, /invalid owner signature/],
      [cert => { cert.authorization.proposal.ciphertext = flip(a.root); }, /invalid owner signature/],
      [cert => { cert.authorization.proposal.commitment = flip(seed); }, /wrong work commitment/],
      [cert => { cert.authorization.proposal.workId = 'other'; }, /wrong configuration or work/],
      [cert => { cert.votes[0].id = 'v3'; }, /invalid vote/]
    ]) {
      const bad = structuredClone(first);
      mutate(bad);
      assert.throws(() => verifier.verifyAppend([], zero, a, bad), expected);
      assert.throws(() => rs[3].observe([bad], one), expected);
    }

    // A genuine certificate from a separate owner and committee.
    for (let i = 0; i < 3; i++) foreign.open(i);
    const fp = foreign.policy;
    const fa = fp.authorize(foreign.owner, [], fp.genesis, a);
    const fc = certify(foreign.replicas, [], fp.genesis, a, fa);
    const foreignOne = fp.verifyAppend([], fp.genesis, a, fc);
    assert.equal(foreignOne.root, one.root);
    assert.throws(() => verifier.verifyAppend([], zero, a, fc), /configuration/);
    assert.throws(() => rs[3].observe([fc], foreignOne), /configuration/);

    for (const r of rs) assert.deepEqual(r.observe([first], one), one);
    const chain = [first];
    const authB = p.authorize(owner, chain, one, b);
    assert.equal(authB.proposal.previous, one.digest);
    assert.equal(authB.proposal.epoch, 2);
    assert.equal(authB.proposal.evidence, leafB);
    assert.equal(authB.proposal.ciphertext, b.root);
    assert.throws(() => rs[0].vote(chain, one, a, authA), /position/);
    assert.throws(() => rs[0].vote(chain, one, b, authA), /predecessor/);
    assert.throws(() => rs[0].vote(chain, one,
      { ...b, bundle: A.bundle, anchorId: hash(A.anchor) }, authB), /duplicate certified evidence/);
    assert.throws(() => rs[0].vote(chain, { ...one, root: flip(one.root) }, b, authB), /root/);
    assert.throws(() => rs[0].vote([], one, b, authB), /checkpoint/);
    for (const change of [{ index: 0 }, { size: 1 }, { size: 3 },
      { root: flip(b.root) }, { root: b.root.toUpperCase() },
      { consistency: '[]' }, { inclusion: '[]' },
      { inclusion: JSON.stringify([flip(leafA)]) },
      { consistency: JSON.stringify([flip(leafB)]) },
      { consistency: b.consistency + ' ' }, { inclusion: b.inclusion + ' ' }]) {
      const expected = ('index' in change || 'size' in change) ? /wrong append position or size/ :
        change.root === b.root.toUpperCase() ? /invalid witness digest/ : /^Error: Evidence log rejected\.$/;
      assert.throws(() => rs[0].vote(chain, one, { ...b, ...change }, authB), expected);
    }
    const second = certify([rs[0], rs[1], rs[3]], chain, one, b, authB);
    const two = verifier.verifyAppend(chain, one, b, second);
    assert.equal(two.epoch, 2);
    assert.equal(two.digest, underlying.verifyCertificate(second));
    assert.equal(two.digest, underlying.digest(authB.proposal));
    assert.equal(two.root, log.head().root);
    assert.throws(() => verifier.verifyAppend(chain, one, { ...b, consistency: '[]' }, second),
      /^Error: Evidence log rejected\.$/);
    assert.throws(() => verifier.verifyAppend(chain, one, { ...b, inclusion: '[]' }, second),
      /^Error: Evidence log rejected\.$/);
    assert.throws(() => verifier.verifyAppend(chain, { ...one, root: flip(one.root) }, b, second),
      /wrong pinned root/);
    assert.throws(() => verifier.verifyAppend(chain, one, b, first), /predecessor/);
    const full = [first, second];
    assert.deepEqual(verifier.verifyHistory(full, two), two);
    assert.throws(() => verifier.verifyHistory([second], two), /skipped/);
    assert.throws(() => verifier.verifyHistory(full, one), /checkpoint/);
    assert.throws(() => verifier.verifyHistory(full, { ...two, root: flip(two.root) }), /root/);
    assert.throws(() => verifier.verifyAppend(full, two, b, second), /exhausted/);

    // v2 observes the second certificate without voting for it.
    for (let i = 0; i < 4; i++) {
      assert.deepEqual(rs[i].observe(full, two), two);
      f.reopen(i);
      assert.throws(() => rs[i].observe([], zero), /high-water/);
      assert.throws(() => rs[i].observe(chain, one), /high-water/);
      assert.throws(() => rs[i].vote(chain, one, b, authB), /high-water/);
      assert.throws(() => rs[i].vote([], zero, a, authA), /high-water/);
      assert.throws(() => rs[i].observe(full, { ...two, root: flip(two.root) }), /root/);
      assert.deepEqual(rs[i].observe(full, two), two);
    }
  } finally {
    try { f.close(); } finally { foreign.close(); }
  }
});

test('policy snapshots its trust inputs and rejects malformed schedules', () => {
  const owner = key();
  const voters = Array.from({ length: 4 }, (_, i) => ({ id: `v${i}`, key: publicHex(key()) }));
  const pins = { owner: publicHex(owner), voters, anchors: [['synthetic-anchor']] };
  const p = witnessPolicy(pins);
  const before = p.config;
  pins.anchors[0][0] = 'different-anchor';
  assert.notEqual(witnessPolicy(pins).config, before);
  assert.equal(p.config, before);
  for (const anchors of [[], [[]], [['']], [['a', 'a']], [[null]], [['a', 'b', 'c', 'd', 'e']]]) {
    assert.throws(() => witnessPolicy({ ...pins, anchors }));
  }
  assert.throws(() => witnessPolicy({ ...pins, path: 'outside.sqlite' }));
  assert.throws(() => witnessPolicy({ ...pins, voters: voters.slice(1) }), /need four voters/);
});

test('bounded schema rejects hostile containers without executing input code', () => {
  const f = lab([['synthetic-anchor']]);
  try {
    const { pins, policy: p, owner } = f;
    const zero = p.genesis;
    const a = { bundle: '{}', anchorId: hash('synthetic-anchor'), index: 0,
      size: 1, root: EMPTY_ROOT, inclusion: '[]', consistency: '[]' };
    let calls = 0;
    const trap = () => { calls++; throw new Error('input code executed'); };
    const proxy = value => new Proxy(value, { get: trap, ownKeys: trap,
      getPrototypeOf: trap, getOwnPropertyDescriptor: trap });
    const getter = (value, name) => Object.defineProperty(value, name,
      { enumerable: true, configurable: true, get: trap });
    const hidden = value => Object.defineProperty(value, 'extra', { value: true });
    const shape = /invalid witness object/;
    assert.throws(() => witnessPolicy(proxy(pins)), shape);
    assert.throws(() => witnessPolicy({ ...pins, voters: proxy(pins.voters) }), /need four voters/);
    assert.throws(() => witnessPolicy({ ...pins, voters: [getter({ ...pins.voters[0] }, 'key'),
      ...pins.voters.slice(1)] }), shape);
    assert.throws(() => witnessPolicy({ ...pins, anchors: [getter(['x'], '0')] }), shape);
    assert.throws(() => witnessPolicy({ ...pins, anchors: [hidden(['x'])] }), /invalid anchor set/);
    assert.throws(() => witnessPolicy({ ...pins, anchors: [new Array(1)] }), /invalid anchor set/);
    assert.throws(() => witnessPolicy({ ...pins, anchors: [Object.assign(['x'],
      { [Symbol.iterator]: trap })] }), /invalid anchor set/);
    assert.throws(() => witnessPolicy({ ...pins, anchors: new Array(257) }), /invalid anchor schedule/);
    assert.throws(() => witnessPolicy({ ...pins, anchors: [['x'.repeat(1048577)]] }), /invalid anchor text/);
    assert.throws(() => witnessPolicy({ ...pins, anchors: [['é'.repeat(524289)]] }), /invalid anchor text/);
    assert.throws(() => witnessPolicy({ ...pins, anchors: [['\ud800']] }), /invalid anchor text/);
    const block = 'x'.repeat(1048576);
    const eight = Array.from({ length: 8 }, () => [block]);
    assert.doesNotThrow(() => witnessPolicy({ ...pins, anchors: eight }));
    assert.throws(() => witnessPolicy({ ...pins, anchors: [...eight, ['x']] }), /anchor byte budget exceeded/);
    assert.doesNotThrow(() => witnessPolicy({ ...pins,
      anchors: Array.from({ length: 256 }, () => ['x']) }));
    assert.throws(() => p.verifyHistory(proxy([]), zero), /invalid history length/);
    assert.throws(() => p.verifyHistory(new Array(1000000), zero), /invalid history length/);
    assert.throws(() => p.verifyHistory(hidden([]), zero), /invalid history length/);
    assert.throws(() => p.verifyHistory([], getter({ ...zero }, 'root')), shape);
    assert.throws(() => p.verifyHistory([], { ...zero, epoch: -0 }), /invalid witness integer/);
    assert.throws(() => p.verifyHistory([], { ...zero, epoch: NaN }), /invalid witness integer/);
    assert.throws(() => p.verifyHistory([], { ...zero, epoch: 0n }), /invalid witness integer/);
    assert.throws(() => p.verifyHistory([], { ...zero, [Symbol('extra')]: 1 }), shape);
    assert.throws(() => p.verifyHistory([], Object.assign(Object.create(null), zero)), shape);
    assert.throws(() => p.authorize(owner, [], zero, getter({ ...a }, 'bundle')), shape);
    assert.throws(() => p.authorize(owner, [], zero, proxy(a)), shape);
    assert.throws(() => p.authorize(owner, [], zero, hidden({ ...a })), shape);
    assert.throws(() => p.authorize(owner, [], zero, { ...a, bundle: block + 'x' }), /invalid bundle/);
    assert.throws(() => p.authorize(owner, [], zero, { ...a, bundle: 'é'.repeat(524289) }), /invalid bundle/);
    assert.throws(() => p.authorize(owner, [], zero, { ...a, inclusion: 'x'.repeat(1537) }), /invalid witness proof/);
    assert.throws(() => p.authorize(owner, [], zero, { ...a, consistency: 'x'.repeat(1537) }), /invalid witness proof/);
    const auth = { proposal: { config: p.config, deployment: 'astra-exact-witness-v1',
      workId: 'exact-evidence-append-v1', epoch: 1, previous: zero.digest,
      commitment: EMPTY_ROOT, ciphertext: EMPTY_ROOT, evidence: EMPTY_ROOT },
      ownerSignature: '0'.repeat(128) };
    const vote = { id: 'v0', signature: '0'.repeat(128) };
    const cert = { authorization: auth, votes: [vote, vote, vote] };
    assert.throws(() => p.verifyAppend([], zero, a, { ...cert,
      votes: [getter({ ...vote }, 'signature'), vote, vote] }), shape);
    assert.throws(() => p.verifyHistory([{ ...cert, votes: proxy(cert.votes) }], zero), /need exactly three votes/);
    assert.throws(() => p.verifyHistory([{ ...cert, votes: new Array(1000000) }], zero), /need exactly three votes/);
    const r = f.open(0);
    assert.throws(() => r.vote([], zero, a, { ...auth, proposal: proxy(auth.proposal) }), shape);
    assert.throws(() => r.observe([hidden({ ...cert })], zero), shape);
    assert.equal(calls, 0);
    assert.deepEqual(r.observe([], zero), zero);
  } finally { f.close(); }
});
