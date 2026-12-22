import test from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync, sign } from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Voter, keyId, genesisHead, inspect, extend, proveNew } from './roster.mjs';

const j = JSON.stringify;
const read = JSON.parse;
const digest = n => n.toString(16).padStart(64, '0');
const committee = () => Array.from({ length: 4 }, () => generateKeyPairSync('ed25519').privateKey)
  .sort((a, b) => keyId(a) < keyId(b) ? -1 : 1);
const ids = keys => keys.map(keyId);
const sorted = votes => votes.sort((a, b) => a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0);

function fixture(t) {
  const dir = mkdtempSync(join(tmpdir(), 'lapin-roster-'));
  t.after(() => rmSync(dir, { recursive: true, force: true, maxRetries: 3, retryDelay: 100 }));
  const a = committee(), b = committee(), c = committee();
  const enrolled = ids([...a, ...b, ...c]);
  const genesis = j([digest(0), ids(a)]);
  const start = { history: '[]', state: inspect(genesis, '[]', genesisHead(genesis, enrolled), enrolled) };
  const pathFor = key => join(dir, keyId(key) + '.sqlite');
  const open = key => new Voter(pathFor(key), key, genesis, enrolled);
  const args = (s, p) => [genesis, s.history, s.state.head, j(p)];
  function old(key, s, p) {
    const voter = open(key);
    try { return read(voter.signOld(...args(s, p))); }
    finally { voter.close(); }
  }
  const fresh = (key, s, p) => read(proveNew(key, ...args(s, p), enrolled));
  const cert = (s, p, olds, news = []) => [p, sorted(olds.map(k => old(k, s, p))), sorted(news.map(k => fresh(k, s, p)))];
  const add = (s, entry) => extend(genesis, s.history, s.state.head, j(entry), enrolled);
  const append = (s, d = digest(1)) => ['append', s.state.head, s.state.generation, s.state.height + 1, d, s.state.keys];
  const rotate = (s, keys) => ['rotate', s.state.head, s.state.generation + 1, s.state.height, s.state.digest, ids(keys)];
  return { a, b, c, genesis, enrolled, start, old, fresh, cert, add, append, rotate, args, pathFor, open };
}

test('append, rotate, append, rotate with complete replay and external pin', t => {
  const { a, b, c, genesis, enrolled, start, cert, add, append, rotate, old } = fixture(t);
  const one = add(start, cert(start, append(start), a.slice(1)));
  const rotation = cert(one, rotate(one, b), a.slice(0, 3), b.slice(1));
  const two = add(one, rotation);
  assert.equal(two.state.height, 1);
  assert.equal(two.state.generation, 1);
  assert.equal(two.state.digest, one.state.digest);
  assert.deepEqual(two.state.keys, ids(b));
  assert.throws(() => old(a[0], two, append(two)), /not an old voter/);
  assert.throws(() => add(two, rotation), /wrong parent/);
  const three = add(two, cert(two, append(two, digest(2)), b));
  const four = add(three, cert(three, rotate(three, c), b, c));
  assert.equal(four.state.generation, 2);
  assert.equal(four.state.height, 2);
  assert.deepEqual(inspect(genesis, four.history, four.state.head, enrolled), four.state);
  assert.throws(() => inspect(genesis, four.history, three.state.head, enrolled), /checkpoint/);
  assert.throws(() => inspect(genesis, three.history, four.state.head, enrolled), /checkpoint/);
  assert.throws(() => inspect(j([digest(9), ids(a)]), four.history, four.state.head, enrolled), /wrong parent/);
  // An independently stale checkpoint cannot establish freshness.
  assert.deepEqual(inspect(genesis, three.history, three.state.head, enrolled), three.state);
  const altered = read(four.history);
  altered[0][1][0][1] = '00'.repeat(64);
  assert.throws(() => inspect(genesis, j(altered), four.state.head, enrolled), /signature/);
});

for (const first of ['append', 'rotate']) {
  test(`one durable old lock after ${first}, including reopen and exact retry`, t => {
    const { a, b, c, start, old, append, rotate } = fixture(t);
    const p = first === 'append' ? append(start) : rotate(start, b);
    const signature = old(a[0], start, p);
    assert.deepEqual(old(a[0], start, p), signature);
    for (const conflict of [append(start, digest(8)), rotate(start, c)]) {
      assert.throws(() => old(a[0], start, conflict), /conflicting old vote/);
    }
    assert.deepEqual(old(a[0], start, p), signature);
  });
}

test('both thresholds, one unavailable key succeeds and two fail closed', t => {
  const { a, b, start, cert, add, rotate } = fixture(t);
  const p = rotate(start, b);
  const entry = cert(start, p, a.slice(0, 3), b.slice(0, 3));
  const [, old, fresh] = entry;
  for (let n = 0; n < 3; n++) {
    assert.throws(() => add(start, [p, old.slice(0, n), fresh]), /threshold/);
    assert.throws(() => add(start, [p, old, fresh.slice(0, n)]), /threshold/);
  }
  assert.equal(add(start, entry).state.generation, 1);
});

test('duplicate votes, mixed committees, wrong proposal and role separation', t => {
  const { a, b, c, start, cert, add, rotate, fresh } = fixture(t);
  const p = rotate(start, b);
  const [, old, news] = cert(start, p, a, b);
  const other = rotate(start, c);
  const foreign = fresh(c[0], start, other);
  const reject = (o, n) => assert.throws(() => add(start, [p, o, n]));
  reject([old[0], old[0], old[1]], news);
  reject(old, [news[0], news[0], news[1]]);
  reject(old.slice().reverse(), news);
  reject(sorted([old[0], old[1], news[0]]), news);
  reject(old, sorted([news[0], news[1], foreign]));
  reject(news, old);
  reject([...old, old[0]], news);
  assert.throws(() => add(start, [other, old, news]));
  // Deliberately create signatures with authorized IDs but the wrong domain.
  const wrong = (key, domain) => [keyId(key), sign(null, Buffer.from('PetitLapin/roster/v1/' + domain + '\0' + j(p)), key).toString('hex')];
  reject(a.map(k => wrong(k, 'new')), news);
  reject(old, b.map(k => wrong(k, 'old')));
  reject(a.map(k => wrong(k, 'unrelated')), news);
  const bad = structuredClone(news);
  bad[0][1] = bad[1][1];
  reject(old, bad);
});

test('reject invalid transitions before signing and verification', t => {
  const { a, b, c, start, old, fresh, add, rotate, append } = fixture(t);
  const r = rotate(start, b), p = append(start);
  const change = (v, index, value) => v.map((x, i) => i === index ? value : x);
  const overlap = [keyId(a[0]), ...ids(b).slice(1)].sort();
  const duplicate = ids(b); duplicate[1] = duplicate[0];
  for (const bad of [change(r, 0, 'recover'), change(r, 1, digest(99)), change(r, 2, 2),
    change(r, 3, 1), change(r, 4, digest(3)), change(r, 5, overlap), change(r, 5, duplicate),
    change(r, 5, ids(b).reverse()), change(r, 5, ids(b).slice(1)), change(p, 2, 1),
    change(p, 3, 2), change(p, 3, 0), change(p, 5, ids(c)), change(p, 4, 'AB'.repeat(32)),
    change(p, 4, null), change(p, 3, 1.5), change(p, 3, '1'), [...p, 7], {}, null]) {
    assert.throws(() => old(a[0], start, bad));
    assert.throws(() => add(start, [bad, [], []]));
  }
  assert.throws(() => fresh(c[0], start, r), /not a new voter/);
  assert.throws(() => fresh(a[0], start, p), /not a new voter/);
  assert.throws(() => fresh(b[0], start, change(r, 5, overlap)), /overlapping/);
  assert.doesNotThrow(() => old(a[0], start, p));
});

test('canonical bounded wire format, malformed signatures and append role rejection', t => {
  const { a, genesis, enrolled, start, cert, add, append } = fixture(t);
  const head = start.state.head;
  for (const bad of [[], null, '{}', '[ ]', '[]\n', '[', '[null]', ' '.repeat(1048577), j(Array(257).fill(null))]) {
    assert.throws(() => inspect(genesis, bad, head, enrolled));
  }
  assert.throws(() => inspect(genesis, '[]', undefined, enrolled));
  assert.throws(() => genesisHead(j([digest(0), Array(4).fill(keyId(a[0]))]), enrolled), /unique and sorted/);
  const [p, votes] = cert(start, append(start), a.slice(0, 3));
  assert.throws(() => add(start, [p, votes, votes]));
  assert.throws(() => add(start, [p, votes.slice(0, 2), []]), /threshold/);
  for (const bad of ['00', '00'.repeat(64), 'FF'.repeat(64), 1, null]) {
    const copy = structuredClone(votes); copy[0][1] = bad;
    assert.throws(() => add(start, [p, copy, []]));
  }
  assert.throws(() => extend(genesis, '[]', head, ' ' + j([p, votes, []]), enrolled), /noncanonical/);
  assert.throws(() => extend(genesis, '[]', head, j([p, votes, []]).replace(',0,1,', ',0,1.0,'), enrolled), /noncanonical/);
});

test('database pins signer and genesis across reopen', t => {
  const { a, genesis, enrolled, start, open, pathFor, append, old } = fixture(t);
  const other = j([digest(9), ids(a)]);
  const p = append(start);
  const voter = open(a[0]);
  try {
    const alternate = [...p];
    alternate[1] = genesisHead(other, enrolled);
    assert.throws(() => voter.signOld(other, '[]', alternate[1], j(alternate)), /untrusted genesis/);
  } finally { voter.close(); }
  const rejectOpen = (key, root) => assert.throws(() => {
    const unexpected = new Voter(pathFor(a[0]), key, root, enrolled);
    unexpected.close();
  }, /database identity mismatch/);
  rejectOpen(a[0], other);
  rejectOpen(a[1], genesis);
  assert.doesNotThrow(() => old(a[0], start, p));
  for (const path of [':memory:', 'file:lock.sqlite', 'relative.sqlite', pathFor(a[0]) + '\0x']) {
    assert.throws(() => new Voter(path, a[0], genesis, enrolled), /absolute local/);
  }
});

test('all four roster IDs require independent enrollment even with three valid proofs', t => {
  const { a, b, genesis, enrolled, start, old, fresh, add, rotate } = fixture(t);
  const outsider = committee()[0];
  const p = rotate(start, b);
  p[5] = [...ids(b.slice(0, 3)), keyId(outsider)].sort();
  const rawVote = (key, role) => [keyId(key), sign(null, Buffer.from('PetitLapin/roster/v1/' + role + '\0' + j(p)), key).toString('hex')];
  const entry = [p, a.slice(0, 3).map(k => rawVote(k, 'old')), b.slice(0, 3).map(k => rawVote(k, 'new'))];
  assert.throws(() => add(start, entry), /unenrolled voter/);
  assert.throws(() => old(a[0], start, p), /unenrolled voter/);
  assert.throws(() => fresh(b[0], start, p), /unenrolled voter/);
  const approved = [...enrolled, keyId(outsider)];
  const next = extend(genesis, '[]', start.state.head, j(entry), approved);
  assert.equal(next.state.generation, 1);
  assert.throws(() => inspect(genesis, next.history, next.state.head, enrolled), /unenrolled voter/);
  for (const id of ['00'.repeat(32), 'ff'.repeat(32)]) {
    const bad = structuredClone(p);
    bad[5] = [...ids(b.slice(0, 3)), id].sort();
    assert.throws(() => old(a[0], start, bad), /unenrolled voter/);
    assert.throws(() => genesisHead(j([digest(0), bad[5]]), enrolled), /unenrolled voter/);
  }
  assert.throws(() => genesisHead(genesis, [...enrolled, enrolled[0]]), /duplicate enrollment/);
  assert.throws(() => genesisHead(genesis, []), /enrollment bound/);
  assert.throws(() => genesisHead(genesis, Array(1029).fill(enrolled[0])), /enrollment bound/);
  assert.doesNotThrow(() => old(a[0], start, rotate(start, b)));
});

test('stale or malformed candidates cannot consume a fresh old lock', t => {
  const { a, genesis, start, open, append, args } = fixture(t);
  const voter = open(a[0]);
  const p = append(start);
  try {
    assert.throws(() => voter.signOld(genesis, '[]', digest(99), j(p)), /checkpoint/);
    assert.throws(() => voter.signOld(genesis, '[]', start.state.head, ' ' + j(p)), /noncanonical/);
    assert.throws(() => voter.signOld(genesis, '[]', start.state.head, ' '.repeat(1025)));
    assert.doesNotThrow(() => voter.signOld(...args(start, append(start, digest(2)))));
  } finally { voter.close(); }
});

test('different valid quorum subsets commit to the same proposal head', t => {
  const { a, b, start, cert, add, rotate } = fixture(t);
  const p = rotate(start, b);
  const [, old, fresh] = cert(start, p, a, b);
  const left = add(start, [p, old.slice(0, 3), fresh.slice(1)]);
  const right = add(start, [p, old.slice(1), fresh.slice(0, 3)]);
  assert.notEqual(left.history, right.history);
  assert.deepEqual(left.state, right.state);
  const extra = structuredClone(old);
  extra[3][1] = '00'.repeat(64);
  assert.throws(() => add(start, [p, extra, fresh]), /bad signature/);
});

test('split partial locks can prevent every proposed quorum', t => {
  const { a, start, old, append } = fixture(t);
  const x = append(start, digest(1)), y = append(start, digest(2));
  for (let i = 0; i < 4; i++) old(a[i], start, i < 2 ? x : y);
  for (let i = 0; i < 4; i++) {
    assert.throws(() => old(a[i], start, i < 2 ? y : x), /conflicting old vote/);
    assert.throws(() => old(a[i], start, append(start, digest(3))), /conflicting old vote/);
  }
});

test('exhaustive 3-of-4 intersection with at most one Byzantine voter', () => {
  const members = [0, 1, 2, 3];
  const subsets = Array.from({ length: 16 }, (_, mask) => members.filter(i => mask & (1 << i)));
  const quorums = subsets.filter(s => s.length >= 3);
  const faults = subsets.filter(s => s.length <= 1);
  assert.equal(quorums.length, 5);
  let cases = 0;
  for (const x of quorums) for (const y of quorums) for (const bad of faults) {
    const shared = x.filter(i => y.includes(i));
    assert.ok(shared.length >= 2);
    assert.ok(shared.some(i => !bad.includes(i)));
    cases++;
  }
  assert.equal(cases, 125);
});

test('counterexample: separate operation locks certify conflicting children', t => {
  const { a, b, start, append, rotate, add, fresh } = fixture(t);
  const locks = new Map();
  // Intentionally unsafe alternative, confined to this test.
  function splitVote(key, p) {
    const slot = j([keyId(key), start.state.head, 0, 0, p[0]]);
    assert.ok(!locks.has(slot) || locks.get(slot) === j(p));
    locks.set(slot, j(p));
    return [keyId(key), sign(null, Buffer.from('PetitLapin/roster/v1/old\0' + j(p)), key).toString('hex')];
  }
  const p = append(start), r = rotate(start, b);
  const left = add(start, [p, a.slice(0, 3).map(k => splitVote(k, p)), []]);
  const right = add(start, [r, a.slice(1).map(k => splitVote(k, r)), b.slice(0, 3).map(k => fresh(k, start, r))]);
  assert.notEqual(left.state.head, right.state.head);
  assert.equal(left.state.height, 1);
  assert.equal(right.state.generation, 1);
  assert.equal(locks.size, 6);
});
