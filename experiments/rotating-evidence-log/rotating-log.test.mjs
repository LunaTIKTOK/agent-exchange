// SPDX-License-Identifier: MIT
// experiments/rotating-evidence-log/rotating-log.test.mjs
import test, { before } from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync, createHash, sign } from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { runAudit, serializeAudit } from '../portable-work-audit/relay.mjs';
import { evidenceHash, createHashTree } from '../exact-evidence-log/evidence-log.mjs';
import { keyId, genesisHead, extend } from '../roster-transition/roster.mjs';
import { createRotatingLog } from './rotating-log.mjs';

const j = JSON.stringify;
const read = JSON.parse;
const ids = keys => keys.map(keyId);
const committee = () => Array.from({ length: 4 }, () => generateKeyPairSync('ed25519').privateKey)
  .sort((a, b) => keyId(a) < keyId(b) ? -1 : 1);
const append = bundle => j(['append', bundle]);
const rotate = keys => j(['rotate', ids(keys)]);
let x, y, leafX, leafY;

// Exactly two sequential audit runs for the entire file.
before(async () => {
  async function fixture() {
    const { bundle, anchor } = await runAudit();
    return serializeAudit(bundle, anchor);
  }
  x = await fixture();
  y = await fixture();
  leafX = evidenceHash(x.bundle, x.anchor);
  leafY = evidenceHash(y.bundle, y.anchor);
  assert.notEqual(leafX, leafY, 'fixtures must yield distinct evidence');
  assert.notEqual(x.anchor, y.anchor, 'wrong-anchor test requires distinct anchors');
});

function setup(t, schedule = [x.anchor, y.anchor]) {
  const dir = mkdtempSync(join(tmpdir(), 'lapin-rotating-'));
  t.after(() => rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 }));
  const a = committee(), b = committee();
  const enrolled = ids([...a, ...b]).sort();
  const policy = j([ids(a), enrolled, schedule]);
  const log = createRotatingLog(policy);
  const start = { history: '[]', evidence: '[]', pin: log.startHead };
  const args = (s, request) => [s.history, s.evidence, s.pin, request];
  const path = key => join(dir, keyId(key) + '.sqlite');
  function vote(role, key, s, request) {
    const signer = log.openSigner(path(key), key);
    try { return read(signer[role](...args(s, request))); }
    finally { signer.close(); }
  }
  const old = (key, s, request) => vote('old', key, s, request);
  const fresh = (key, s, request) => vote('fresh', key, s, request);
  function certificate(s, request, previous, incoming = []) {
    const p = read(log.propose(...args(s, request)));
    return [p, previous.map(k => old(k, s, request)), incoming.map(k => fresh(k, s, request))];
  }
  function add(s, request, entry) {
    const result = log.advance(...args(s, request), j(entry));
    // Simulate the trusted parent accepting and separately retaining a successor.
    return { ...result, pin: result.state.head };
  }
  return { log, a, b, start, policy, enrolled, old, fresh, certificate, add, args, path };
}

// Independent encoding of the documented commitment for test expectations.
function hash(domain, value) {
  return createHash('sha256').update('PetitLapin/rotating-evidence-log/v1/' + domain + '\0' + j(value)).digest('hex');
}
function digest(policy, head) {
  return hash('commitment', [hash('policy', read(policy)), head.size, head.root]);
}

test('real audit, dual-quorum rotation, real second audit and complete pinned replay', t => {
  const { log, a, b, start, policy, enrolled, old, fresh, certificate, add, args } = setup(t);
  const tree = createHashTree();
  const genesis = j([digest(policy, tree.head()), ids(a)]);
  assert.equal(log.startHead, genesisHead(genesis, enrolled));
  assert.equal(log.verify('[]', '[]', start.pin).root, tree.head().root);
  const first = append(x.bundle);
  const c1 = certificate(start, first, a.slice(0, 3));
  const one = add(start, first, c1);
  tree.append(leafX);
  assert.equal(one.state.digest, digest(policy, tree.head()));
  assert.equal(one.state.root, tree.head().root);
  assert.equal(one.state.size, 1);
  const r = rotate(b);
  const corrupt = { ...one, evidence: j([y.bundle]) };
  assert.throws(() => old(a[0], corrupt, r), /Evidence log rejected/);
  assert.throws(() => fresh(b[0], corrupt, r), /Evidence log rejected/);
  assert.throws(() => fresh(b[0], { ...one, evidence: '[]' }, r), /evidence count/);
  assert.throws(() => old(a[0], one, j(['rotate', ids(b), y.bundle])), /tuple/);
  assert.throws(() => fresh(a[0], one, r), /not a new voter/);
  assert.throws(() => old(b[0], one, r), /not an old voter/);
  assert.throws(() => fresh(b[0], one, append(y.bundle)), /new proof requires rotation/);
  const c2 = certificate(one, r, a.slice(1), b.slice(0, 3));
  assert.throws(() => add(one, r, [c2[0], c2[2], c2[1]]), /unauthorized voter/);
  const badPossession = read(j(c2));
  badPossession[2][0][1] = '00'.repeat(64);
  assert.throws(() => add(one, r, badPossession), /bad signature/);
  const repeatedPossession = read(j(c2));
  repeatedPossession[2][1] = repeatedPossession[2][0];
  assert.throws(() => add(one, r, repeatedPossession), /duplicate/);
  assert.throws(() => add(one, r, [c2[0], c1[1], c2[2]]), /bad signature/);
  assert.throws(() => add(one, r, [c2[0], c2[1], c2[2].slice(1)]), /threshold/);
  assert.throws(() => add(one, r, [c2[0], c2[1].slice(1), c2[2]]), /threshold/);
  assert.throws(() => add(one, r, c1), /certificate proposal mismatch/);
  const two = add(one, r, c2);
  assert.equal(two.evidence, one.evidence);
  assert.equal(two.state.root, leafX);
  assert.equal(two.state.size, 1);
  assert.equal(two.state.digest, digest(policy, tree.head()));
  assert.deepEqual(log.verify(two.history, two.evidence, two.pin), two.state);
  assert.throws(() => log.verify(one.history, one.evidence, two.pin), /checkpoint/);
  assert.deepEqual(log.verify(one.history, one.evidence, one.pin), one.state);
  assert.deepEqual(old(a[1], one, r), c2[1][0]);
  assert.throws(() => old(a[1], one, append(y.bundle)), /conflicting old vote/);
  for (const k of ['size', 'height', 'root', 'digest']) assert.equal(two.state[k], one.state[k]);
  assert.equal(two.state.generation, 1);
  assert.deepEqual(two.state.keys, ids(b));
  assert.notEqual(two.pin, one.pin);
  assert.throws(() => log.verify(two.history, j([x.bundle, y.bundle]), two.pin), /evidence count/);
  const second = append(y.bundle);
  assert.throws(() => old(a[0], two, second), /not an old voter/);
  const c3 = certificate(two, second, b.slice(1));
  assert.throws(() => add(two, second, [c3[0], c2[1], []]), /unauthorized voter/);
  assert.throws(() => add(two, second, [c3[0], c2[2], []]), /bad signature/);
  assert.throws(() => add(two, second, [c3[0], c3[1], c2[2]]));
  const three = add(two, second, c3);
  tree.append(leafY);
  assert.deepEqual(read(three.evidence), [x.bundle, y.bundle]);
  assert.equal(three.state.root, tree.head().root);
  const pairRoot = createHash('sha256').update(Buffer.of(1))
    .update(Buffer.from(leafX, 'hex')).update(Buffer.from(leafY, 'hex')).digest('hex');
  assert.equal(three.state.root, pairRoot);
  assert.deepEqual(read(three.history).map(([p]) => [p[3], p[4]]), [
    [1, digest(policy, { size: 1, root: leafX })],
    [1, digest(policy, { size: 1, root: leafX })],
    [2, digest(policy, { size: 2, root: pairRoot })]
  ]);
  assert.equal(three.state.digest, digest(policy, tree.head()));
  assert.equal(three.state.size, 2);
  assert.equal(three.state.height, 2);
  assert.equal(three.state.generation, 1);
  assert.deepEqual(log.verify(three.history, three.evidence, three.pin), three.state);
  assert.throws(() => log.verify(three.history, three.evidence, two.pin), /checkpoint/);
  assert.throws(() => log.verify(two.history, two.evidence, three.pin), /checkpoint/);
  assert.throws(() => log.verify(three.history, j([y.bundle, x.bundle]), three.pin), /Evidence log rejected/);
  const damaged = read(three.history);
  damaged[0][1][0][1] = '00'.repeat(64);
  assert.throws(() => log.verify(j(damaged), three.evidence, three.pin), /signature/);
  assert.throws(() => log.propose(...args(three, first)), /schedule exhausted/);
});

test('wrong anchor, exact bytes, duplicate leaf, static policy and bounded canonical wires', t => {
  const { log, a, b, start, policy, enrolled, old, certificate, add, path } = setup(t, [x.anchor, x.anchor]);
  const first = append(x.bundle);
  assert.throws(() => old(a[0], start, append(y.bundle)), /Evidence log rejected/);
  assert.throws(() => old(a[0], start, append(x.bundle + '\n')), /Evidence log rejected/);
  assert.throws(() => old(a[0], start, ' ' + first), /noncanonical/);
  assert.throws(() => old(a[0], start, j(['append', x.bundle, x.anchor])), /tuple/);
  assert.throws(() => old(a[0], start, j(['append', leafX])), /Evidence log rejected/);
  assert.throws(() => log.verify('[]', '[ ]', start.pin), /noncanonical/);
  assert.throws(() => log.verify('[ ]', '[]', start.pin), /noncanonical/);
  assert.throws(() => log.verify('[]', [], start.pin), /wire bound/);
  assert.throws(() => createRotatingLog(new String(policy)), /wire bound/);
  assert.throws(() => createRotatingLog(j([ids(a), enrolled, [x.anchor + '\n']])), /noncanonical/);
  assert.throws(() => old(a[0], start, j(['append', read(x.bundle)])), /Evidence log rejected/);
  assert.throws(() => old(a[0], start, j(['rotate', ids(a)])), /overlapping rosters/);
  assert.throws(() => old(a[0], start, 'é'.repeat(4 * 1024 * 1024 + 1)), /wire bound/);
  assert.throws(() => log.advance('[]', '[]', start.pin, rotate(b), ' '.repeat(4097)), /wire bound/);
  assert.throws(() => log.verify('[]', ' '.repeat(8 * 1024 * 1024 + 1), start.pin), /wire bound/);
  assert.throws(() => log.verify(' '.repeat(1024 * 1024 + 1), '[]', start.pin));
  assert.throws(() => log.verify('[]', '[]', undefined));
  assert.throws(() => createRotatingLog(' ' + policy), /noncanonical/);
  assert.throws(() => createRotatingLog(j([ids(a), enrolled, []])), /schedule bound/);
  assert.throws(() => createRotatingLog(j([ids(a), enrolled, Array(17).fill(x.anchor)])), /schedule bound/);
  assert.throws(() => createRotatingLog(j([ids(a).reverse(), enrolled, [x.anchor]])), /sorted/);
  const outsider = committee()[0];
  const wrong = [...ids(b.slice(0, 3)), keyId(outsider)].sort();
  assert.throws(() => old(a[0], start, j(['rotate', wrong])), /unenrolled/);
  const one = add(start, first, certificate(start, first, a.slice(0, 3)));
  assert.throws(() => old(a[0], one, first), /Evidence log rejected/);
  const changed = createRotatingLog(j([ids(a), enrolled, [x.anchor, y.anchor]]));
  assert.notEqual(changed.startHead, start.pin);
  assert.throws(() => changed.verify(one.history, one.evidence, one.pin), /wrong parent/);
  assert.throws(() => changed.openSigner(path(a[0]), a[0]).close(), /database identity mismatch/);
  assert.throws(() => log.openSigner(path(a[0]), a[1]).close(), /database identity mismatch/);
  const signer = log.openSigner(path(a[0]), a[0]);
  signer.close();
  signer.close();
  assert.throws(() => signer.old('[]', '[]', start.pin, first), /closed/);
  assert.throws(() => signer.fresh('[]', '[]', start.pin, rotate(b)), /closed/);
});

test('append and rotation share the durable old lock in both orders across reopen', t => {
  const { a, b, start, old } = setup(t);
  const p = append(x.bundle), r = rotate(b);
  for (const [key, first, other] of [[a[0], p, r], [a[1], r, p]]) {
    const signature = old(key, start, first);
    assert.deepEqual(old(key, start, first), signature);
    assert.throws(() => old(key, start, other), /conflicting old vote/);
    assert.deepEqual(old(key, start, first), signature);
  }
});

test('a roster-valid certificate with a false evidence commitment fails replay and both signing paths', t => {
  const { log, a, b, start, policy, enrolled, old, fresh, add } = setup(t);
  const genesis = j([digest(policy, createHashTree().head()), ids(a)]);
  // Synthetic adversarial fixture only. Bypass the wrapper to isolate its
  // additional validation from the existing roster signature checks.
  const p = ['append', start.pin, 0, 1, '00'.repeat(32), ids(a)];
  const message = Buffer.from('PetitLapin/roster/v1/old\0' + j(p));
  const votes = a.slice(0, 3).map(k => [keyId(k), sign(null, message, k).toString('hex')]);
  const entry = [p, votes, []];
  const accepted = extend(genesis, '[]', start.pin, j(entry), enrolled);
  const bad = { history: accepted.history, evidence: j([x.bundle]), pin: accepted.state.head };
  assert.throws(() => add(start, append(x.bundle), entry), /certificate proposal mismatch/);
  assert.throws(() => log.verify(bad.history, bad.evidence, bad.pin), /historical evidence commitment/);
  assert.throws(() => old(a[3], bad, rotate(b)), /historical evidence commitment/);
  assert.throws(() => fresh(b[0], bad, rotate(b)), /historical evidence commitment/);

  // A correct final commitment must not conceal a false intermediate one.
  const tree = createHashTree();
  tree.append(leafX);
  tree.append(leafY);
  const p2 = ['append', bad.pin, 0, 2, digest(policy, tree.head()), ids(a)];
  const message2 = Buffer.from('PetitLapin/roster/v1/old\0' + j(p2));
  const votes2 = a.slice(0, 3).map(k => [keyId(k), sign(null, message2, k).toString('hex')]);
  const repaired = extend(genesis, bad.history, bad.pin, j([p2, votes2, []]), enrolled);
  const masked = { history: repaired.history, evidence: j([x.bundle, y.bundle]), pin: repaired.state.head };
  assert.equal(repaired.state.digest, digest(policy, tree.head()));
  assert.throws(() => log.verify(masked.history, masked.evidence, masked.pin), /historical evidence commitment/);
  assert.throws(() => old(a[3], masked, rotate(b)), /historical evidence commitment/);
  assert.throws(() => fresh(b[0], masked, rotate(b)), /historical evidence commitment/);
});
