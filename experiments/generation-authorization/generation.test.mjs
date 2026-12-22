import test from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync, randomBytes, verify } from 'node:crypto';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { committee, publicHex, model, sha256 } from '../durable-epoch-checkpoint/epoch.mjs';
import { generation, prove, DOMAIN, LIMIT } from './generation.mjs';

const ed = () => generateKeyPairSync('ed25519').privateKey;
const nonce = () => randomBytes(32).toString('hex');
const clone = structuredClone;
const flip = s => (s[0] === '0' ? '1' : '0') + s.slice(1);
const rejects = fn => assert.throws(fn, Error);

function proxy(role) {
  const privateKey = ed();
  const transport = generateKeyPairSync('x25519').publicKey
    .export({ format: 'der', type: 'spki' }).toString('hex');
  return { privateKey, registration: { role, label: nonce(), signing: publicHex(privateKey), transport } };
}

function setup(t) {
  const owner = ed();
  const voters = Array.from({ length: 4 }, () => ed());
  const root = { owner: publicHex(owner), voters: voters.map((key, i) =>
    ({ id: `v${i}`, key: publicHex(key) })) };
  const api = generation(root);
  const dir = mkdtempSync(join(tmpdir(), 'astra-generation-'));
  const paths = voters.map((_, i) => join(dir, `v${i}.sqlite`));
  const open = (i, mode) => api.replica(paths[i], `v${i}`, voters[i], mode);
  const replicas = voters.map((_, i) => open(i, 'init'));
  t.after(() => replicas.forEach(r => r.close()));

  function draft(chain = [], pin = api.genesis) {
    const a = proxy('p0');
    const b = proxy('p1');
    const data = { context: nonce(), challenge: nonce(), p0: a.registration, p1: b.registration };
    const manifest = api.prepare(chain, pin, data);
    const proofs = { p0: prove(a.privateKey, 'p0', manifest), p1: prove(b.privateKey, 'p1', manifest) };
    const enrollment = { manifest, proofs };
    const candidate = api.authorize(owner, chain, pin, enrollment);
    // Independently approved local draft supplies the expected proposal digest.
    const next = api.candidateTip(chain, pin, enrollment);
    return { a, b, data, enrollment, candidate, next };
  }

  function certify(chain = [], pin = api.genesis, d = draft(chain, pin)) {
    const votes = replicas.map(r => r.vote(chain, pin, d.candidate));
    const item = { enrollment: d.candidate.enrollment,
      certificate: { authorization: d.candidate.authorization, votes: votes.slice(0, 3) } };
    const result = [...chain, item];
    assert.deepEqual(api.verifyHistory(result, d.next), d.next);
    return { chain: result, pin: d.next, votes, d };
  }
  return { api, root, owner, voters, replicas, paths, open, draft, certify };
}

test('Node 24 SQLite, three sequential generations and independent verification', t => {
  assert.equal(process.versions.node.split('.')[0], '24');
  const f = setup(t);
  const recipient = generation(clone(f.root));
  let chain = [], pin = f.api.genesis;
  for (let epoch = 1; epoch <= 3; epoch++) {
    const result = f.certify(chain, pin);
    chain = result.chain;
    pin = result.pin;
    assert.equal(pin.epoch, epoch);
    assert.deepEqual(recipient.verifyHistory(chain, pin), pin);
    for (const r of f.replicas) assert.deepEqual(r.observe(chain, pin), pin);
    const alternate = clone(chain);
    alternate.at(-1).certificate.votes = result.votes.slice(1);
    assert.deepEqual(recipient.verifyHistory(alternate, pin), pin);
  }
});

test('root snapshot, canonical roster and stable policy', t => {
  const f = setup(t);
  const reordered = clone(f.root);
  reordered.voters.reverse();
  assert.equal(generation(reordered).policy, f.api.policy);
  const original = f.api.policy;
  f.root.voters[0].key = f.root.owner;
  rejects(() => generation(f.root));
  assert.equal(f.api.policy, original);
  assert.equal(f.certify().pin.epoch, 1);
});

test('reject duplicate roles, reused signing and transport identities, labels and contexts', t => {
  const f = setup(t);
  const first = f.certify();
  const fresh = f.draft(first.chain, first.pin);
  const old = first.d.data;
  const edits = [
    x => { x.p1.signing = x.p0.signing; },
    x => { x.p1.transport = x.p0.transport; },
    x => { x.p0.signing = f.root.owner; },
    x => { x.p1.signing = f.root.voters[2].key; },
    x => { x.p0.signing = old.p1.signing; },
    x => { x.p1.transport = old.p0.transport; },
    x => { x.p0.label = old.p1.label; },
    x => { x.p1.label = x.p0.label; },
    x => { x.context = old.context; },
    x => { x.challenge = old.challenge; },
    x => { x.p0.role = 'p1'; }
  ];
  for (const edit of edits) {
    const x = clone(fresh.data);
    edit(x);
    rejects(() => f.api.prepare(first.chain, first.pin, x));
  }
});

test('strict SPKI, point validation and canonical object shapes', t => {
  const f = setup(t);
  const d = f.draft();
  for (const edit of [
    x => { x.p0.signing = x.p0.signing.toUpperCase(); },
    x => { x.p0.signing += '00'; },
    x => { x.p0.signing = x.p0.transport; },
    x => { x.p0.signing = x.p0.signing.slice(0, 24) + '01' + '00'.repeat(31); },
    x => { x.p0.transport = x.p0.transport.slice(0, 24) + '00'.repeat(32); },
    x => { x.p0.transport = x.p0.transport.slice(0, 24) + 'ff'.repeat(32); },
    x => { x.p0.transport = x.p0.transport.slice(0, 24) + '01' + '00'.repeat(31); },
    x => { x.p0.transport = x.p0.transport.slice(0, 24) + 'ec' + 'ff'.repeat(30) + '7f'; },
    x => { x.p0.transport = x.p0.transport.slice(0, 24) + 'ed' + 'ff'.repeat(30) + '7f'; },
    x => { x.p0.transport = x.p0.transport.slice(0, 24) + '09' + '00'.repeat(30) + '80'; },
    x => { x.p0.signing = x.p0.signing.slice(0, 24) + '00'.repeat(32); },
    x => { x.p0.signing = x.p0.signing.slice(0, 24) + 'ed' + 'ff'.repeat(30) + '7f'; },
    x => { x.p0.signing = x.p0.signing.slice(0, 24) + '01' + '00'.repeat(30) + '80'; },
    x => { x.extra = true; },
    x => { x.p1.extra = true; },
    x => { x.challenge = 'a'.repeat(63); },
    x => { Object.defineProperty(x, 'context', { get() { throw Error('getter ran'); } }); }
  ]) {
    const x = clone(d.data);
    edit(x);
    rejects(() => f.api.prepare([], f.api.genesis, x));
  }
  let read = false;
  const x = clone(d.data);
  Object.defineProperty(x, 'challenge', { get() { read = true; return nonce(); } });
  rejects(() => f.api.prepare([], f.api.genesis, x));
  assert.equal(read, false);
  rejects(() => f.api.prepare([], f.api.genesis, new Proxy(d.data, {})));
});

test('both possession signatures bind entire manifest and their respective roles', t => {
  const f = setup(t);
  const d = f.draft();
  const donor = f.draft();
  rejects(() => prove(d.a.privateKey, 'p1', d.enrollment.manifest));
  for (const edit of [
    e => { delete e.proofs.p1; },
    e => { e.proofs.p0 = flip(e.proofs.p0); },
    e => { [e.proofs.p0, e.proofs.p1] = [e.proofs.p1, e.proofs.p0]; },
    e => { e.proofs.p1 = donor.enrollment.proofs.p1; },
    e => { e.manifest.challenge = nonce(); },
    e => { e.manifest.context = nonce(); },
    e => { e.manifest.p1.transport = donor.data.p1.transport; },
    e => { e.manifest.p0.label = nonce(); },
    e => { e.manifest.generation = 2; },
    e => { e.manifest.previous = nonce(); },
    e => { e.manifest.domain = DOMAIN + '.other'; },
    e => { e.manifest.policy = nonce(); },
    e => { e.manifest.workId = 'another-work'; }
  ]) {
    const e = clone(d.enrollment);
    edit(e);
    rejects(() => f.api.authorize(f.owner, [], f.api.genesis, e));
    rejects(() => f.replicas[0].vote([], f.api.genesis,
      { enrollment: e, authorization: d.candidate.authorization }));
  }
  rejects(() => f.api.authorize(ed(), [], f.api.genesis, d.enrollment));
  assert.equal(f.certify([], f.api.genesis, d).pin.epoch, 1);
});

test('valid possession and owner signatures cannot override enrollment semantics', t => {
  const f = setup(t);
  const first = f.certify();
  const { chain, pin } = first;
  const d = f.draft(chain, pin);
  const p = d.candidate.authorization.proposal;
  const c = committee({ deployment: p.deployment, workId: p.workId,
    owner: f.root.owner, voters: f.root.voters, seed: f.api.policy,
    genesis: f.api.genesis.digest });
  const bytes = (tag, ...values) => Buffer.from(JSON.stringify([DOMAIN, tag, ...values]));
  const reused = /reused identity or generation value/;
  const stale = /wrong generation or predecessor/;
  for (const [edit, reason] of [
    [m => { m.p0.signing = first.d.data.p1.signing; }, reused],
    [m => { m.p1.transport = first.d.data.p0.transport; }, reused],
    [m => { m.p1.label = first.d.data.p0.label; }, reused],
    [m => { m.context = first.d.data.context; }, reused],
    [m => { m.challenge = first.d.data.challenge; }, reused],
    [m => { m.previous = f.api.genesis.digest; }, stale]
  ]) {
    const m = clone(d.enrollment.manifest);
    edit(m);
    const keys = {
      p0: m.p0.signing === first.d.data.p1.signing ? first.d.b.privateKey : d.a.privateKey,
      p1: d.b.privateKey
    };
    const proofs = {};
    for (const role of ['p0', 'p1']) {
      proofs[role] = prove(keys[role], role, m);
      assert.ok(verify(null, bytes('possession', role, m), keys[role],
        Buffer.from(proofs[role], 'hex')));
    }
    const enrollment = { manifest: m, proofs };
    const authorization = c.authorize(f.owner, pin,
      sha256(bytes('manifest', m)), sha256(bytes('proofs', proofs)));
    const h = c.digest(authorization.proposal);
    assert.ok(verify(null, Buffer.from(JSON.stringify(['epoch/owner/v1', h])),
      f.owner, Buffer.from(authorization.ownerSignature, 'hex')));
    assert.throws(() => f.api.authorize(f.owner, chain, pin, enrollment), reason);
    assert.throws(() => f.api.candidateTip(chain, pin, enrollment), reason);
    assert.throws(() => f.replicas[0].vote(chain, pin,
      { enrollment, authorization }), reason);
  }
  assert.equal(f.certify(chain, pin, d).pin.epoch, 2);
});

test('independently authenticated roots reject foreign histories and certificate substitution', t => {
  const a = setup(t);
  const b = setup(t);
  const x = a.certify();
  const y = b.certify();
  assert.notEqual(a.api.policy, b.api.policy);
  assert.notEqual(a.api.genesis.digest, b.api.genesis.digest);
  assert.notEqual(x.pin.digest, y.pin.digest);
  for (const [local, own, foreign] of [[a, x, y], [b, y, x]]) {
    const recipient = generation(clone(local.root));
    assert.deepEqual(recipient.verifyHistory(own.chain, own.pin), own.pin);
    assert.throws(() => recipient.verifyHistory(foreign.chain, foreign.pin),
      /wrong policy anchor/);
    const mixed = clone(own.chain);
    mixed[0].certificate = clone(foreign.chain[0].certificate);
    assert.throws(() => recipient.verifyHistory(mixed, own.pin), /proposal mismatch/);
    const votesOnly = clone(own.chain);
    votesOnly[0].certificate.votes = clone(foreign.chain[0].certificate.votes);
    assert.throws(() => recipient.verifyHistory(votesOnly, own.pin), /invalid vote/);
    const next = local.draft(own.chain, own.pin);
    for (const bad of [mixed, votesOnly]) {
      rejects(() => local.api.prepare(bad, own.pin, next.data));
      rejects(() => local.api.authorize(local.owner, bad, own.pin, next.enrollment));
      rejects(() => local.api.candidateTip(bad, own.pin, next.enrollment));
      rejects(() => local.replicas[0].vote(bad, own.pin, next.candidate));
      rejects(() => local.replicas[0].observe(bad, own.pin));
    }
  }
});

test('genuine owner signature over incorrect evidence or manifest hash cannot obtain a vote', t => {
  const f = setup(t);
  const d = f.draft();
  const p = d.candidate.authorization.proposal;
  const c = committee({ deployment: p.deployment, workId: p.workId,
    owner: f.root.owner, voters: f.root.voters, seed: f.api.policy, genesis: f.api.genesis.digest });
  for (const [ciphertext, evidence] of [[nonce(), p.evidence], [p.ciphertext, nonce()]]) {
    const authorization = c.authorize(f.owner, f.api.genesis, ciphertext, evidence);
    const bad = { enrollment: d.enrollment, authorization };
    rejects(() => f.replicas[0].vote([], f.api.genesis, bad));
  }
  const forged = clone(d.candidate);
  forged.authorization.ownerSignature = flip(forged.authorization.ownerSignature);
  rejects(() => f.replicas[0].vote([], f.api.genesis, forged));
  assert.equal(f.certify([], f.api.genesis, d).pin.epoch, 1);
});

test('recipient rejects forged owner, forged quorum and malformed certificate', t => {
  const f = setup(t);
  const { chain, pin } = f.certify();
  for (const edit of [
    c => { c.authorization.ownerSignature = flip(c.authorization.ownerSignature); },
    c => { c.votes[0].signature = flip(c.votes[0].signature); },
    c => { c.votes.pop(); },
    c => { c.votes[2] = c.votes[1]; },
    c => { c.votes[1].id = 'v9'; },
    c => { c.authorization.proposal.previous = nonce(); },
    c => { c.authorization.proposal.epoch = 3; },
    c => { c.extra = 1; }
  ]) {
    const bad = clone(chain);
    edit(bad[0].certificate);
    rejects(() => f.api.verifyHistory(bad, pin));
  }
});

test('tampered historical evidence blocks owner, validator, observer and recipient', t => {
  const f = setup(t);
  const one = f.certify();
  const two = f.certify(one.chain, one.pin);
  const next = f.draft(two.chain, two.pin);
  for (const edit of [
    p => { p.enrollment.proofs.p0 = flip(p.enrollment.proofs.p0); },
    p => { p.enrollment.manifest.context = nonce(); },
    p => { p.enrollment = clone(two.chain[1].enrollment); },
    p => { delete p.enrollment.proofs.p1; },
    p => { p.certificate.votes[1].signature = flip(p.certificate.votes[1].signature); }
  ]) {
    const bad = clone(two.chain);
    edit(bad[0]);
    rejects(() => f.api.verifyHistory(bad, two.pin));
    rejects(() => f.api.prepare(bad, two.pin, next.data));
    rejects(() => f.api.candidateTip(bad, two.pin, next.enrollment));
    rejects(() => f.api.authorize(f.owner, bad, two.pin, next.enrollment));
    rejects(() => f.replicas[0].vote(bad, two.pin, next.candidate));
    rejects(() => f.replicas[0].observe(bad, two.pin));
  }
});

test('exact external checkpoint, stale history, replay and skipped generations', t => {
  const f = setup(t);
  const one = f.certify();
  const two = f.certify(one.chain, one.pin);
  assert.deepEqual(f.api.verifyHistory(one.chain, one.pin), one.pin);
  // A matching stale pin still authenticates the historical prefix.
  const stateless = generation(clone(f.root));
  assert.deepEqual(stateless.verifyHistory(one.chain, clone(one.pin)), one.pin);
  const staleDraft = f.draft(one.chain, one.pin);
  assert.deepEqual(stateless.candidateTip(one.chain, one.pin,
    staleDraft.enrollment), staleDraft.next);
  assert.deepEqual(f.replicas[0].observe(two.chain, two.pin), two.pin);
  assert.throws(() => f.replicas[0].observe(one.chain, one.pin),
    /history omits or conflicts with durable high-water checkpoint/);
  assert.throws(() => f.replicas[0].vote(one.chain, one.pin, staleDraft.candidate),
    /history omits or conflicts with durable high-water checkpoint/);
  rejects(() => f.api.verifyHistory(one.chain, two.pin));
  rejects(() => f.api.verifyHistory(two.chain, one.pin));
  rejects(() => f.api.verifyHistory(two.chain, { epoch: 2, digest: nonce() }));
  rejects(() => f.api.verifyHistory([two.chain[1]], one.pin));
  rejects(() => f.api.verifyHistory([...one.chain, ...one.chain], two.pin));
  rejects(() => f.api.authorize(f.owner, one.chain, one.pin, one.d.enrollment));
  rejects(() => f.replicas[0].vote(one.chain, one.pin, one.d.candidate));
  rejects(() => f.api.verifyHistory(two.chain, undefined));
  rejects(() => f.api.verifyHistory([], { epoch: -0, digest: f.api.genesis.digest }));
  rejects(() => f.api.verifyHistory(new Array(LIMIT + 1), f.api.genesis));
  rejects(() => f.api.verifyHistory(new Array(1), one.pin));
  const extra = clone(one.chain);
  extra.extra = true;
  rejects(() => f.api.verifyHistory(extra, one.pin));
});

test('generation limit permits the final transition and rejects further enrollment', t => {
  const f = setup(t);
  let chain = [], pin = f.api.genesis;
  let last;
  for (let i = 1; i <= LIMIT; i++) {
    last = f.certify(chain, pin);
    chain = last.chain;
    pin = last.pin;
  }
  assert.equal(pin.epoch, LIMIT);
  assert.deepEqual(f.api.verifyHistory(chain, pin), pin);
  const data = { context: nonce(), challenge: nonce(),
    p0: proxy('p0').registration, p1: proxy('p1').registration };
  assert.throws(() => f.api.prepare(chain, pin, data), /invalid generation/);
  const beyond = clone(last.d.enrollment);
  beyond.manifest.generation = LIMIT + 1;
  beyond.manifest.previous = pin.digest;
  assert.throws(() => f.api.candidateTip(chain, pin, beyond), /invalid generation/);
  assert.throws(() => f.api.authorize(f.owner, chain, pin, beyond), /invalid generation/);
  assert.throws(() => f.replicas[0].vote(chain, pin,
    { enrollment: beyond, authorization: last.d.candidate.authorization }),
    /invalid generation/);
  rejects(() => f.api.verifyHistory([...chain, chain.at(-1)],
    { epoch: LIMIT + 1, digest: pin.digest }));
});

test('SQLite lock survives close and reopen, exact retry is idempotent', t => {
  const f = setup(t);
  const a = f.draft();
  const b = f.draft();
  const first = f.replicas[0].vote([], f.api.genesis, a.candidate);
  f.replicas[0].close();
  const db = new DatabaseSync(f.paths[0], { readOnly: true });
  try {
    const row = db.prepare('SELECT epoch,digest FROM locks').get();
    assert.equal(row.epoch, 1);
    assert.equal(row.digest, a.next.digest);
  } finally { db.close(); }
  rejects(() => f.open(0, 'init'));
  rejects(() => f.api.replica(f.paths[0], 'v1', f.voters[1], 'reopen'));
  f.replicas[0] = f.open(0, 'reopen');
  rejects(() => f.replicas[0].vote([], f.api.genesis, b.candidate));
  const retry = f.replicas[0].vote([], f.api.genesis, a.candidate);
  assert.ok(first.id === retry.id && first.signature === retry.signature);
  const one = f.certify([], f.api.genesis, a);
  f.replicas[0].observe(one.chain, one.pin);
  f.replicas[0].close();
  f.replicas[0] = f.open(0, 'reopen');
  rejects(() => f.replicas[0].observe([], f.api.genesis));
  rejects(() => f.replicas[0].vote([], f.api.genesis, a.candidate));
});

test('caller mutation cannot change accepted snapshots', t => {
  const f = setup(t);
  const d = f.draft();
  const e = clone(d.enrollment);
  const candidate = f.api.authorize(f.owner, [], f.api.genesis, e);
  e.manifest.context = nonce();
  e.proofs.p0 = flip(e.proofs.p0);
  assert.ok(Object.isFrozen(candidate.enrollment.manifest.p0));
  assert.ok(Object.isFrozen(candidate.authorization.proposal));
  assert.ok(candidate.enrollment.manifest.context !== e.manifest.context);
  assert.ok(f.replicas[0].vote([], f.api.genesis, candidate));
});

test('existing committee model checks the conditional quorum boundary', () => {
  const safe = model(3, false);
  assert.equal(safe.assignments, 108);
  assert.equal(safe.conflicts, 0);
  assert.ok(model(2, false).conflicts > 0);
  assert.ok(model(3, true).conflicts > 0);
});
